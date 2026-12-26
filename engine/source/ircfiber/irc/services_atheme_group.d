/// Typed Atheme group discovery and native memo fan-out. Never return a raw
/// INFO line, a recipient roster, or the memo body to the sender.
module ircfiber.irc.services_atheme_group;

import std.algorithm : canFind, endsWith, startsWith;
import std.string : lastIndexOf;

import vibe.data.json : Json;

import ircfiber.irc.services : ServiceFrame, ServiceFrameKind, ServiceFrameSpec, ServicesEndpoint, ServicesTransaction;
import ircfiber.irc.services_atheme : athemeCount, athemeFailed, athemeFrame, athemeRow, athemeValue, registerAtheme;
import ircfiber.irc.services_atheme_channel : readAthemeMemoChannel;
import ircfiber.irc.services_grammar : isAthemeVersion;
import ircfiber.irc.services_identity : printfCapture;
import ircfiber.irc.services_operation : frameComplete, putServiceCapability, requireServicesRevision,
    serviceParam, servicePlainLines, servicesRevision, servicesRevisionFor;
import ircfiber.services.config : ServiceId;
import ircfiber.services.protocol : ServiceAction, ServiceStatus;

void registerAthemeFanoutOperations() {
    registerAtheme(ServiceAction.groupInfo, &groupOperation);
    registerAtheme(ServiceAction.memoSendGroup, &groupOperation);
    registerAtheme(ServiceAction.memoOpsInfo, &opsOperation);
    registerAtheme(ServiceAction.memoSendOps, &opsOperation);
}

private alias Same = bool delegate(string, string);
private enum GROUP_END = "*** End of Info ***";

private Json groupView(const string[] lines, string expected, Same same) {
    string group;
    if (lines.length < 3 || lines[$ - 1] != GROUP_END
            || !athemeValue(lines[0], "Information for ", ":", group)
            || !same(expected, group)) return Json.undefined;
    auto view = Json(["kind": Json("group"), "provider": Json("atheme"), "group": Json(group)]);
    foreach (line; lines[1 .. $ - 1]) {
        if (line == GROUP_END || line.startsWith("Information for ")) return Json.undefined;
        string value;
        if (athemeRow(line, "Registered", value)) {
            // Atheme appends a changing relative age; the absolute date
            // (which also distinguishes re-registered groups) is the basis.
            const age = value.lastIndexOf(" (");
            if (age <= 0 || !value.endsWith(" ago)") || view["registered"].type != Json.Type.undefined)
                return Json.undefined;
            view["registered"] = Json(value[0 .. age]);
        } else if (athemeRow(line, "Founder", value)) {
            if (!value.length || view["founder"].type != Json.Type.undefined) return Json.undefined;
            view["founder"] = Json(value);
        } else if (athemeRow(line, "Description", value)) {
            if (view["description"].type != Json.Type.undefined) return Json.undefined;
            view["description"] = Json(value);
        }
    }
    return view["registered"].type == Json.Type.string ? view : Json.undefined;
}

private void readGroup(ServicesTransaction txn, string group, void delegate(Json) done) {
    athemeFrame(txn, ServiceId.groupServ, "INFO " ~ group, false, (ServiceFrame f, string[] lines) {
        auto view = groupView(lines, group, &txn.sameNick);
        if (view.type != Json.Type.undefined) return done(view);
        string absent;
        if (lines.length == 1 && athemeValue(lines[0], "Group ", " does not exist.", absent)
                && txn.sameNick(group, absent)) {
            txn.complete(ServiceStatus.rejected, "group_not_found");
            return;
        }
        athemeFailed(txn, lines);
    });
}

private struct Fanout {
    ServiceAction action;
    string verb;
    string syntax;
    string field;
    string noun;
}

private enum Fanout GROUP = Fanout(ServiceAction.memoSendGroup, "SENDGROUP", "<!group> <text>", "group", "member");
private enum Fanout OPS = Fanout(ServiceAction.memoSendOps, "SENDOPS", "<#channel> <text>", "channel", "operator");

private void fanoutHelp(ServicesTransaction txn, Fanout mode, void delegate(bool) done) {
    athemeFrame(txn, ServiceId.memoServ, "HELP " ~ mode.verb, false, (ServiceFrame f, string[] lines) {
        done(lines.canFind("Help for " ~ mode.verb ~ ":")
            && lines.canFind("Syntax: " ~ mode.verb ~ " " ~ mode.syntax));
    });
}

private void groupOperation(ServicesTransaction txn) {
    const group = serviceParam(txn, "group");
    const send = txn.request.action == ServiceAction.memoSendGroup;
    const generation = txn.capabilityGeneration();
    const other = send ? ServiceId.groupServ : ServiceId.memoServ;
    txn.resolveService(other, (bool ok, string reason, ServicesEndpoint peer) {
        const ready = ok && isAthemeVersion(peer.version_);
        if (send && !ready) {
            txn.complete(ServiceStatus.unavailable, ok ? "unsupported_version" : reason);
            return;
        }
        readGroup(txn, group, (Json view) {
            if (!ready) {
                // INFO remains useful when this network has no trusted MemoServ.
                auto caps = Json.emptyObject;
                putServiceCapability(caps, GROUP.action, "unsupported", ok ? "unsupported_version" : reason);
                txn.complete(ServiceStatus.confirmed, "", view, "", caps);
                return;
            }
            fanoutHelp(txn, GROUP, (bool available) {
                const owner = send ? peer : txn.endpoint;
                const memo = send ? txn.endpoint : peer;
                const groupRevision = servicesRevisionFor(owner, txn.actor, txn.epoch, view);
                const revision = servicesRevisionFor(memo, txn.actor, txn.epoch, Json(groupRevision));
                reviewedFanout(txn, GROUP, send, available, view, revision, generation);
            });
        });
    });
}

private void opsOperation(ServicesTransaction txn) {
    const channel = serviceParam(txn, "channel");
    if (!channel.startsWith("#")) {
        txn.complete(ServiceStatus.rejected, "channel_type_unsupported");
        return;
    }
    const send = txn.request.action == ServiceAction.memoSendOps;
    const generation = txn.capabilityGeneration();
    readAthemeMemoChannel(txn, channel, (bool eligible, Json basis) {
        auto view = Json(["kind": Json("memoOps"), "provider": Json("atheme"),
            "channel": eligible ? basis["channel"] : Json(channel)]);
        if (!eligible) {
            auto caps = Json.emptyObject;
            putServiceCapability(caps, OPS.action, "denied", "denied");
            txn.complete(send ? ServiceStatus.stale : ServiceStatus.confirmed,
                send ? "revision_changed" : "", view, "", caps);
            return;
        }
        fanoutHelp(txn, OPS, (bool available) {
            reviewedFanout(txn, OPS, send, available, view, servicesRevision(txn, basis), generation);
        });
    });
}

private bool acknowledged(const string[] lines, string noun, string target, Same same, out uint count) {
    if (lines.length != 1) return false;
    enum prefix = "The memo has been successfully sent to %u ";
    string[] caps;
    const singular = printfCapture(prefix ~ noun ~ " on %s.", lines[0], [true, true], caps);
    if (!singular && !printfCapture(prefix ~ noun ~ "s on %s.", lines[0], [true, true], caps)) return false;
    return same(caps[1], target) && athemeCount(caps[0], count) && singular == (count == 1);
}

private void reviewedFanout(ServicesTransaction txn, Fanout mode, bool send, bool available,
        Json view, string revision, ulong generation) {
    if (generation != txn.capabilityGeneration()) {
        txn.complete(ServiceStatus.stale, "authority_changed");
        return;
    }
    auto caps = Json.emptyObject;
    putServiceCapability(caps, mode.action, available ? "allowed" : "unsupported", available ? "" : "module_unavailable");
    if (!send) {
        txn.complete(ServiceStatus.confirmed, "", view, revision, caps);
        return;
    }
    if (!requireServicesRevision(txn, revision, view, caps)) return;
    if (!available) {
        txn.complete(ServiceStatus.unavailable, "module_unavailable");
        return;
    }
    const target = view[mode.field].get!string;
    const body = mode.verb ~ " " ~ target ~ " " ~ serviceParam(txn, "text");
    if (!txn.fits(body)) {
        txn.complete(ServiceStatus.rejected, "line_too_long");
        return;
    }
    auto spec = ServiceFrameSpec([body], ServiceFrameKind.ordinary, null, null, true);
    spec.preflight = () => generation == txn.capabilityGeneration();
    txn.frame(spec, (ServiceFrame f) {
        if (!frameComplete(f)) {
            txn.complete(txn.mutated ? ServiceStatus.unconfirmed : ServiceStatus.unavailable,
                f.reason.length ? f.reason : "frame_incomplete");
            return;
        }
        auto lines = servicePlainLines(f);
        uint recipients;
        if (!acknowledged(lines, mode.noun, target, &txn.sameNick, recipients)) return athemeFailed(txn, lines);
        if (!recipients) {
            txn.complete(ServiceStatus.rejected, "no_memo_recipients");
            return;
        }
        // This is the service's reported count, not proof that individual
        // users received or read a memo; ignore policy deliberately hides that.
        auto receipt = Json(["kind": Json("memoSent"), "recipient": Json(target),
            mode.field: Json(target), "recipients": Json(recipients)]);
        txn.complete(ServiceStatus.confirmed, "", receipt);
    });
}

@("Atheme group INFO binds the target and does not surface private or relative fields")
unittest {
    bool same(string a, string b) { return a == b; }
    string[] lines = ["Information for !team:", "Registered : Jan 1 2026 (2 days ago)",
        "Email : hidden@example.test", "Founder : alice", GROUP_END];
    auto group = groupView(lines, "!team", &same);
    assert(group["registered"].get!string == "Jan 1 2026" && group["founder"].get!string == "alice");
    assert(!group.toString().canFind("hidden@example.test"));
    assert(groupView(lines, "!other", &same).type == Json.Type.undefined);
    assert(groupView(lines[0 .. $ - 1], "!team", &same).type == Json.Type.undefined);
}

@("Atheme fanout ACK distinguishes the native command and approved target")
unittest {
    bool same(string a, string b) { return a == b; }
    uint recipients;
    string[] lines = ["The memo has been successfully sent to 1 member on !team."];
    assert(acknowledged(lines, "member", "!team", &same, recipients) && recipients == 1);
    assert(!acknowledged(lines, "operator", "!team", &same, recipients));
    assert(!acknowledged(lines, "member", "!other", &same, recipients));
    assert(!acknowledged(["The memo has been successfully sent to 2 member on !team."],
        "member", "!team", &same, recipients));
}
