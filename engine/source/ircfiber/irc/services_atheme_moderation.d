/// Actual-user moderation for the pinned stock Atheme AKICK/QUIET grammar.
module ircfiber.irc.services_atheme_moderation;

import std.algorithm : canFind, endsWith, startsWith;
import std.ascii : isAlpha, isDigit;
import std.conv : to;
import std.string : indexOf, split, strip;
import std.uni : icmp;

import vibe.data.json : Json;

import ircfiber.irc.services : ChannelBanEntry, ServiceEffect, ServiceFrame, ServiceFrameKind, ServiceFrameSpec,
    ServiceLiveFrame, ServiceLiveSpec, ServicesActorState, ServicesEndpoint, ServicesTransaction, ServicesWhois;
import ircfiber.irc.services_atheme : athemeCount, athemeRefusal, athemeValue;
import ircfiber.irc.services_operation : frameComplete, putServiceCapability, requireServicesRevision,
    revisionMatches, serviceParam, servicePlainLines, servicesRevision;
import ircfiber.services.protocol : ServiceAction, ServiceStatus, accountIdentifier, containsControl;

private enum REV = "bf55352ddf7ecdacc9c3f7058c5ba05f28887676";
private enum QUIET = "m:";
private enum ADD_SYNTAX = "Syntax: AKICK <#channel> ADD <nickname|hostmask> [!P|!T <minutes>] [reason]";
private enum LIST_SYNTAX = "Syntax: AKICK <#channel> LIST";
private enum QUIET_SYNTAX = "Syntax: QUIET <#channel> <nickname|hostmask>";
private enum UNQUIET_SYNTAX = "Syntax: UNQUIET <#channel> [nickname|hostmask]";
private enum NO_REASON = "no AKICK reason specified";

/// One live MODE change, shared with the legacy moderation lane.
package struct ModeChange {
    bool adding;
    char mode;
    string param;
    string by;
    bool afterBody;
}

package ModeChange[] moderationModeChanges(ServicesTransaction txn, string channel, string status,
                                          const ServiceEffect[] events) {
    ModeChange[] result;
    const lists = txn.isupport("CHANMODES").split(",");
    const always = (lists.length > 0 ? lists[0] : "b") ~ (lists.length > 1 ? lists[1] : "k");
    const onSet = lists.length > 2 ? lists[2] : "l";
    foreach (ref e; events) {
        if (e.command != "MODE" || e.params.length < 2 || !txn.sameNick(e.params[0], channel)) continue;
        bool adding = true;
        size_t next = 2;
        foreach (c; e.params[1]) {
            if (c == '+' || c == '-') { adding = c == '+'; continue; }
            ModeChange m;
            m.adding = adding;
            m.mode = c;
            m.by = e.prefix;
            m.afterBody = e.afterBody;
            if ((status.canFind(c) || always.canFind(c) || adding && onSet.canFind(c)) && next < e.params.length)
                m.param = e.params[next++];
            result ~= m;
        }
    }
    return result;
}

/// Recognise both spellings for routing, but only the pinned protocol's exact
/// spelling will be used for a native removal. Never fall back to raw -b.
package bool athemeQuietMask(string mask) {
    return mask.startsWith("m:") || mask.startsWith("mute:");
}

private bool pinnedVersion(const ref ServicesEndpoint ep) {
    string version_ = ep.version_;
    if (version_.startsWith("VERSION ")) version_ = version_[8 .. $];
    const fields = version_.split();
    if (fields.length < 4 || fields[0] != "atheme-7.3.0-rc2" || icmp(fields[1], ep.server) != 0
            || fields[2].length < 13 || fields[2][0] != ':') return false;
    return REV.startsWith(fields[2][1 .. $]);
}

private bool literalHost(string host) {
    if (!host.length || host.length > 253) return false;
    bool alphanumeric;
    foreach (char c; host) {
        if (isAlpha(c) || isDigit(c)) alphanumeric = true;
        else if (c != '.' && c != '-' && c != '_' && c != ':') return false;
    }
    return alphanumeric;
}

private bool literalQuiet(string mask) {
    enum PREFIX = QUIET ~ "*!*@";
    return mask.startsWith(PREFIX) && literalHost(mask[PREFIX.length .. $]);
}

private string nativeAccount(string name) {
    if (name.startsWith("=")) return "";
    try {
        accountIdentifier(name);
        return name;
    } catch (Exception) return "";
}

/// libathemecore/function.c timediff(): fixed English text, not human text
/// guessed from one success-looking substring.
private string nativeDuration(uint seconds) {
    const days = seconds / 86_400;
    const hours = seconds / 3600 % 24;
    const mins = seconds / 60 % 60;
    const secs = seconds % 60;
    return days.to!string ~ (days == 1 ? " day, " : " days, ") ~ hours.to!string ~ ":"
        ~ (mins < 10 ? "0" : "") ~ mins.to!string ~ ":" ~ (secs < 10 ? "0" : "") ~ secs.to!string;
}

private bool parseDuration(string value, out uint seconds) {
    const w = value.split();
    uint days, hours, mins, secs;
    if (w.length != 3 || !athemeCount(w[0], days) || days > uint.max / 86_400) return false;
    const t = w[2].split(":");
    if (t.length != 3 || !athemeCount(t[0], hours) || hours >= 24 || !athemeCount(t[1], mins) || mins >= 60
            || !athemeCount(t[2], secs) || secs >= 60) return false;
    const total = cast(ulong) days * 86_400 + hours * 3600 + mins * 60 + secs;
    if (total > uint.max) return false;
    seconds = cast(uint) total;
    return nativeDuration(seconds) == value;
}

private bool statusFlags(string line, string channel, bool delegate(string, string) same, out string flags) {
    string subject;
    if (athemeValue(line, "You have no special access to ", ".", subject)
            || athemeValue(line, "You are banned from ", ".", subject)) return same(subject, channel);
    if (!athemeValue(line, "You have access flags +", ".", subject)) return false;
    const at = subject.indexOf(" on ");
    if (at <= 0 || !same(subject[at + 4 .. $], channel)) return false;
    ulong seen;
    foreach (char c; subject[0 .. at]) {
        if (!isAlpha(c)) return false;
        const bit = 1UL << (c >= 'a' ? c - 'a' : c - 'A' + 26);
        if (seen & bit) return false;
        seen |= bit;
    }
    flags = subject[0 .. at];
    return true;
}

private struct AkickRow {
    string target;
    string reason;
    string setter;
    bool timed;
    uint remaining;
}

/// Only parse native bold-delimited fields. A reason supplied from an IRC
/// client is data, never a possible list boundary or `expires:` field.
private bool akickRow(string line, size_t position, out AkickRow row) {
    const head = position.to!string ~ ": \x02";
    enum REASON = "\x02 (\x02";
    enum META = "\x02) [";
    if (!line.startsWith(head) || !line.endsWith("]")) return false;
    auto rest = line[head.length .. $ - 1];
    auto at = rest.indexOf(REASON);
    if (at <= 0) return false;
    row.target = rest[0 .. at];
    foreach (char c; row.target) if (c <= ' ' || c == 127) return false;
    rest = rest[at + REASON.length .. $];
    at = rest.indexOf(META);
    if (at < 0) return false;
    row.reason = rest[0 .. at];
    if (containsControl(row.reason)) return false;
    rest = rest[at + META.length .. $];
    if (rest.startsWith("setter: ")) {
        rest = rest[8 .. $];
        at = rest.indexOf(", ");
        row.setter = at < 0 ? rest : rest[0 .. at];
        if (!row.setter.length || row.setter.canFind(' ') || containsControl(row.setter)) return false;
        rest = at < 0 ? "" : rest[at + 2 .. $];
    }
    if (rest.startsWith("expires: ")) {
        rest = rest[9 .. $];
        at = rest.indexOf(", modified: ");
        if (!parseDuration(at < 0 ? rest : rest[0 .. at], row.remaining)) return false;
        row.timed = true;
        rest = at < 0 ? "" : rest[at + 2 .. $];
    }
    if (!rest.length) return true;
    if (!rest.startsWith("modified: ") || rest.length <= 10) return false;
    foreach (char c; rest[10 .. $]) if (!isDigit(c) && !"ywdhms ".canFind(c)) return false;
    return true;
}

private string akickAck(string target, string channel, uint duration) {
    return "AKICK on " ~ target ~ (duration
        ? " was successfully added for " ~ channel ~ " and will expire in " ~ nativeDuration(duration)
        : " was successfully added to the AKICK list for " ~ channel) ~ ".";
}

package void runAthemeModeration(ServicesTransaction txn, bool delegate(string) reserve) {
    (new NativeModeration(txn, reserve)).start();
}

private final class NativeModeration {
    ServicesTransaction txn;
    bool delegate(string) reserve;
    string channel, op, nick, mask;
    string account, host, flags;
    string prefixes;
    ulong generation, targetChanges;
    ServicesWhois who;

    this(ServicesTransaction txn, bool delegate(string) reserve) {
        this.txn = txn;
        this.reserve = reserve;
        channel = param("channel");
        op = param("operation");
        nick = param("targetNick");
        mask = param("mask");
        generation = txn.capabilityGeneration();
        targetChanges = txn.targetChanges;
    }

    private string param(string key) { return serviceParam(txn, key); }
    private bool same(string a, string b) { return txn.sameNick(a, b); }
    private void unavailable(string reason) { txn.complete(ServiceStatus.unavailable, reason); }
    private void refuse(string reason) { txn.complete(ServiceStatus.rejected, reason); }
    private void stale(string reason) { txn.complete(ServiceStatus.stale, reason); }
    private void unproven(string reason) { txn.complete(ServiceStatus.unconfirmed, reason); }
    private bool reviewing() { return txn.request.action == ServiceAction.channelModerationReview; }
    private void changed(string reason) { if (reviewing()) refuse(reason); else stale(reason); }

    void start() {
        const ep = txn.endpoint;
        if (!pinnedVersion(ep)) return unavailable("version_unsupported");
        if (!channel.startsWith("#")) return refuse("channel_type_unsupported");
        if (txn.actor.state != ServicesActorState.account || !txn.actor.account.length)
            return refuse("identification_required");
        if (op != "ban") {
            const extban = txn.isupport("EXTBAN");
            if (!ep.version_.split().canFind("[InspIRCd]") || !extban.startsWith(",") || !extban[1 .. $].canFind('m'))
                return unavailable("exact_mask_unproven");
            if (!nick.length && !literalQuiet(mask)) return unavailable("removal_not_exact");
        }
        if (!nick.length) return evidence();
        if (txn.isOwnNick(nick) && op != "unban") return refuse("self_target");
        txn.whois(nick, (ServicesWhois result) {
            if (!result.complete) return unavailable("target_unverified");
            if (!result.present || !same(result.nick, nick) || !result.ident.length || !result.host.length)
                return changed("target_offline");
            if (op != "unban" && !txn.channelMember(channel, nick, prefixes)) return changed("target_not_in_channel");
            if (txn.targetChanges != targetChanges) return changed("target_changed");
            who = result;
            if (op == "ban") account = nativeAccount(who.account);
            if (literalHost(who.host)) host = (op == "ban" ? "" : QUIET) ~ "*!*@" ~ who.host;
            if (!account.length && !host.length) return unavailable("exact_mask_unproven");
            evidence();
        });
    }

    private bool current() {
        string mine, theirs;
        return txn.live() && txn.capabilityGeneration() == generation && txn.targetChanges == targetChanges
            && txn.ownChannelStatus(channel, mine) && (!nick.length || op == "unban"
                || txn.channelMember(channel, nick, theirs) && theirs == prefixes);
    }

    private string refusal(const string[] lines) {
        if (lines.length != 1) return "";
        auto reason = athemeRefusal(lines, txn.endpoint.nick);
        if (reason == "denied") return "access_denied";
        if (reason.length) return reason;
        if (lines[0] == "Channel " ~ channel ~ " is not registered." || lines[0] == channel ~ " is not registered.")
            return "channel_unregistered";
        return "";
    }

    private void frame(string body, bool write, void delegate(ServiceFrame) done) {
        if (!txn.fits(body)) return refuse("line_too_long");
        ServiceFrameSpec spec;
        spec.bodies = [body];
        spec.mutating = write;
        if (write) spec.preflight = &current;
        txn.frame(spec, (ServiceFrame f) {
            if (!frameComplete(f)) {
                const reason = f.reason.length ? f.reason : "frame_incomplete";
                if (txn.mutated) unproven(reason);
                else unavailable(reason);
                return;
            }
            done(f);
        });
    }

    private void evidence() {
        frame("STATUS " ~ channel, false, (ServiceFrame status) {
            const lines = servicePlainLines(status);
            const denial = refusal(lines);
            if (denial.length) return refuse(denial);
            if (lines.length != 1 || !statusFlags(lines[0], channel, &same, flags))
                return unavailable("status_unverified");
            // These letters correspond exactly to the checks in akick.c and
            // quiet.c. LIST requires CA_ACLVIEW; don't use oper override.
            if (!flags.canFind('r') || op == "ban" && (!flags.canFind('f') || !flags.canFind('A')))
                return refuse("access_denied");
            const command = op == "ban" ? "AKICK" : op == "mute" ? "QUIET" : "UNQUIET";
            const syntax = op == "ban" ? ADD_SYNTAX : op == "mute" ? QUIET_SYNTAX : UNQUIET_SYNTAX;
            frame("HELP " ~ command, false, (ServiceFrame help) {
                const lines = servicePlainLines(help);
                if (lines.length < 4 || lines[0] != "***** " ~ txn.endpoint.nick ~ " Help *****"
                        || lines[$ - 1] != "***** End of Help *****") return unavailable("help_unavailable");
                const content = lines[1 .. $ - 1];
                if (!content.canFind("Help for " ~ command ~ ":") || !content.canFind(syntax)
                        || op == "ban" && !content.canFind(LIST_SYNTAX)) return unavailable("help_unavailable");
                if (op == "ban") readAkicks(&reviewAkick);
                else readQuiet(&reviewQuiet);
            });
        });
    }

    private void readAkicks(void delegate(AkickRow[], string, long) done) {
        frame("AKICK " ~ channel ~ " LIST", false, (ServiceFrame f) {
            const lines = servicePlainLines(f);
            const reason = refusal(lines);
            if (reason.length && !txn.mutated) return refuse(reason);
            string name;
            if (lines.length < 2 || !athemeValue(lines[0], "AKICK list for ", ":", name) || !same(name, channel)
                    || lines[$ - 1] != "Total of " ~ (lines.length - 2).to!string ~ " entries in " ~ name ~ "'s AKICK list.")
                return unreadable("akick_list_unverified");
            AkickRow[] rows;
            rows.reserve(lines.length - 2);
            foreach (i; 1 .. lines.length - 1) {
                AkickRow r;
                if (!akickRow(f.lines[i].text, i, r)) return unreadable("akick_list_unverified");
                rows ~= r;
            }
            done(rows, name, f.closedAtMs);
        });
    }

    private void unreadable(string reason) { if (txn.mutated) unproven(reason); else unavailable(reason); }

    private Json view() {
        auto j = Json(["kind": Json("channelModeration"), "provider": Json("atheme"), "channel": Json(channel),
            "operation": Json(op)]);
        if (nick.length) j["targetNick"] = Json(nick);
        if (account.length) j["accountMask"] = Json(account);
        if (host.length) j["hostMask"] = Json(host);
        return j;
    }

    private string revision(Json entries) {
        auto j = Json(["provider": Json("atheme"), "channel": Json(channel), "operation": Json(op),
            "entries": entries, "flags": Json(flags), "generation": Json(generation),
            "identity": Json([Json(nick), Json(who.ident), Json(who.host), Json(who.account)]),
            "masks": Json([Json(account), Json(host)])]);
        return servicesRevision(txn, j);
    }

    private Json capability(ServiceAction action, bool hasEntry = true) {
        Json caps;
        putServiceCapability(caps, action, hasEntry ? "allowed" : "denied", hasEntry ? "" : "entry_absent");
        return caps;
    }

    private void reviewAkick(AkickRow[] rows, string nativeChannel, long ignored) {
        auto entries = Json.emptyArray;
        foreach (ref r; rows)
            entries ~= Json([Json(r.target), Json(r.reason), Json(r.setter), Json(r.timed)]);
        auto data = view();
        data["canAlways"] = Json(true);
        data["alwaysKicks"] = Json(true);
        const rev = revision(entries);
        auto caps = capability(ServiceAction.channelModerationApply);
        if (!current()) return stale("capabilities_changed");
        if (reviewing()) return txn.complete(ServiceStatus.confirmed, "", data, rev, caps);
        if (param("nativeAtheme") != "true") return stale("provider_changed");
        if (!requireServicesRevision(txn, rev, data, caps)) return;
        const subject = param("subject");
        const exact = subject == "account" ? account : subject == "host" ? host : "";
        if (!exact.length || mask != exact) return stale("mask_changed");
        foreach (ref r; rows) if (same(r.target, exact)) return refuse("already_set");
        const duration = param("durationSec").to!uint;
        if (duration % 60) return refuse("invalid_duration");
        auto reason = param("reason");
        if (reason.length > 110 || containsControl(reason) || reason.canFind('|') || reason.strip() != reason)
            return refuse("invalid_reason");
        // Account display names are protected primary nicks on the pinned
        // build (or direct account names with no_nick_ownership). Unlike
        // `=nick`, the verified canonical name won't retarget on a NICK.
        const body = "AKICK " ~ channel ~ " ADD " ~ exact ~ (duration ? " !T " ~ (duration / 60).to!string : " !P")
            ~ (reason.length ? " " ~ reason : "");
        frame(body, true, (ServiceFrame f) {
            const lines = servicePlainLines(f);
            const denial = refusal(lines);
            if (denial.length) return refuse(denial);
            if (lines.length != 1) return unproven("akick_ack_unverified");
            const line = lines[0];
            if (line == exact ~ " is already on the AKICK list for " ~ nativeChannel) return refuse("already_set");
            if (line == "Channel " ~ nativeChannel ~ " access list is full.") return refuse("ban_list_full");
            string conflict;
            if (athemeValue(line, exact ~ " already has flags ", " on " ~ nativeChannel, conflict)
                    || athemeValue(line, "The more general mask ", " is already on the AKICK list for " ~ nativeChannel, conflict))
                return refuse("entry_conflict");
            if (line != akickAck(exact, nativeChannel, duration)) return unproven("akick_ack_unverified");
            readAkicks((AkickRow[] after, string canonical, long closedAt) {
                if (canonical != nativeChannel) return unproven("readback_mismatch");
                AkickRow* found;
                foreach (ref r; after) if (same(r.target, exact)) {
                    if (found !is null) return unproven("readback_mismatch");
                    found = &r;
                }
                if (found is null || found.target != exact || !same(found.setter, txn.actor.account)
                        || found.reason != (reason.length ? reason : NO_REASON) || found.timed != (duration != 0))
                    return unproven("readback_mismatch");
                auto result = Json(["kind": Json("channelModerationAkick"), "provider": Json("atheme"),
                    "channel": Json(channel)]);
                if (duration) {
                    const elapsed = (closedAt - f.dispatchedAtMs) / 1000 + 2;
                    if (!found.remaining || found.remaining > duration || duration - found.remaining > elapsed)
                        return unproven("readback_mismatch");
                    result["expiresAt"] = Json(closedAt + found.remaining * 1000L);
                }
                txn.complete(ServiceStatus.confirmed, "", result);
            });
        });
    }

    private void readQuiet(void delegate(ServiceLiveFrame) done) {
        ServiceLiveSpec spec;
        spec.line = "MODE " ~ channel ~ " b";
        spec.banList = channel;
        txn.live(spec, (ServiceLiveFrame f) {
            if (!f.complete || !f.listed) return unreadable("ban_list_unreadable");
            done(f);
        });
    }

    private ModeChange[] modeChanges(const ServiceEffect[] effects) {
        const p = txn.isupport("PREFIX");
        const at = p.indexOf(')');
        return moderationModeChanges(txn, channel, at > 0 && p[0] == '(' ? p[1 .. at] : "", effects);
    }

    private bool sameQuiet(string a, string b) {
        if (a.startsWith("mute:")) a = a[5 .. $];
        else if (a.startsWith(QUIET)) a = a[2 .. $];
        else return false;
        return b.startsWith(QUIET) && same(a, b[2 .. $]);
    }

    private static Json entry(const ref ChannelBanEntry row) {
        return Json(["mask": Json(row.mask), "setBy": Json(row.setBy), "setAt": Json(row.setAt)]);
    }

    private void reviewQuiet(ServiceLiveFrame f) {
        const exact = nick.length ? host : mask;
        auto entries = Json.emptyArray;
        ChannelBanEntry found;
        foreach (ref b; f.bans) if (sameQuiet(b.mask, exact)) {
            if (found.mask.length || b.mask != exact) return unavailable("exact_mask_unproven");
            found = b;
            entries ~= entry(b);
        }
        foreach (ref m; modeChanges(f.events)) if (m.mode == 'b' && sameQuiet(m.param, exact))
            return stale("entry_changed");
        if (!current()) return stale("capabilities_changed");
        if (!op.length) {
            auto data = Json(["kind": Json("channelModerationList"), "provider": Json("atheme"),
                "channel": Json(channel), "entries": entries]);
            const rev = servicesRevision(txn, Json(["nativeQuiet": Json(channel), "mask": Json(mask),
                "flags": Json(flags), "entries": entries]));
            if (txn.request.action == ServiceAction.channelModerationList)
                return txn.complete(ServiceStatus.confirmed, "", data, rev);
            if (!found.mask.length || found.setBy != param("setBy") || found.setAt.to!string != param("setAt"))
                return stale("entry_changed");
            if (!revisionMatches(txn.request.expectedRevision, rev)) return stale("revision_changed");
            return changeQuiet(exact, false);
        }
        auto data = view();
        data["entries"] = entries;
        if (op == "mute") data["immediate"] = Json(true);
        const rev = revision(entries);
        auto caps = op == "mute" ? capability(ServiceAction.channelModerationApply, !found.mask.length)
            : capability(ServiceAction.channelModerationRemove, found.mask.length > 0);
        if (reviewing()) return txn.complete(ServiceStatus.confirmed, "", data, rev, caps);
        if (param("nativeAtheme") != "true") return stale("provider_changed");
        if (!requireServicesRevision(txn, rev, data, caps)) return;
        if (param("durationSec") != "0" || param("subject") != "host" || mask != exact)
            return refuse("exact_mask_unproven");
        if (found.mask.length) return refuse("already_set");
        changeQuiet(exact, true);
    }

    private void changeQuiet(string exact, bool adding) {
        const body = (adding ? "QUIET " : "UNQUIET ") ~ channel ~ " " ~ exact[QUIET.length .. $];
        if (!txn.fits(body)) return refuse("line_too_long");
        if (!reserve(exact)) return unavailable("moderation_busy");
        const ep = txn.endpoint;
        const prefix = ep.nick ~ "!" ~ ep.ident ~ "@" ~ ep.host;
        ServiceFrameSpec spec;
        spec.bodies = [body];
        spec.kind = ServiceFrameKind.observe;
        spec.mutating = true;
        spec.preflight = &current;
        spec.terminal = (const ref ServiceFrame f) {
            if (refusal(servicePlainLines(f)).length) return true;
            foreach (ref m; modeChanges(f.effects)) if (m.afterBody && m.mode == 'b' && sameQuiet(m.param, exact))
                return true;
            return false;
        };
        txn.frame(spec, (ServiceFrame f) {
            if (!frameComplete(f)) return unreadable(f.reason.length ? f.reason : "frame_incomplete");
            size_t touched;
            string setter;
            foreach (ref m; modeChanges(f.effects)) {
                if (m.mode != 'b') continue;
                const ours = icmp(m.by, prefix) == 0 || icmp(m.by, ep.server) == 0;
                if (sameQuiet(m.param, exact)) {
                    ++touched;
                    if (ours && m.afterBody && m.adding == adding && m.param == exact) setter = m.by;
                } else if (ours && m.afterBody) return unproven("effect_ambiguous");
            }
            const denial = refusal(servicePlainLines(f));
            if (!touched && denial.length) return refuse(denial);
            if (touched != 1 || !setter.length || denial.length) return unproven("effect_ambiguous");
            readQuiet((ServiceLiveFrame after) {
                foreach (ref m; modeChanges(after.events)) if (m.mode == 'b' && sameQuiet(m.param, exact))
                    return unproven("entry_replaced");
                auto result = Json(["kind": Json(adding ? "channelModerationEntry" : "channelModerationRemoved"),
                    "provider": Json("atheme"), "channel": Json(channel), "mask": Json(exact)]);
                size_t count;
                foreach (ref b; after.bans) if (sameQuiet(b.mask, exact)) {
                    if (!adding || ++count != 1 || b.mask != exact || !(icmp(b.setBy, setter) == 0
                            || same(b.setBy, ep.nick) || icmp(b.setBy, ep.server) == 0))
                        return unproven("readback_mismatch");
                    result["setAt"] = Json(b.setAt);
                    result["setBy"] = Json(b.setBy);
                }
                if (adding && count != 1) return unproven("readback_mismatch");
                txn.complete(ServiceStatus.confirmed, "", result);
            });
        });
    }
}

@("Atheme moderation requires anchored exact duration, account and list evidence")
unittest {
    assert(akickAck("signedin", "#test", 86_400)
        == "AKICK on signedin was successfully added for #test and will expire in 1 day, 0:00:00.");
    uint remaining;
    assert(parseDuration("0 days, 23:59:59", remaining) && remaining == 86_399);
    assert(!parseDuration("1 days, 00:00:00", remaining));
    AkickRow row;
    assert(akickRow("1: \x02signedin\x02 (\x02Spam\x02) [setter: founder, expires: 0 days, 23:59:59, modified: 1s]", 1, row));
    assert(row.timed && row.remaining == 86_399 && row.setter == "founder");
    assert(!akickRow("1: \x02signedin\x02 (\x02Spam) [setter: founder, expires: 0 days, 23:59:59]", 1, row));
    assert(literalQuiet("m:*!*@192.0.2.1"));
    assert(!literalQuiet("m:*!*@*.example.test") && !literalQuiet("m:*!*@192.0.2.0/24"));
}
