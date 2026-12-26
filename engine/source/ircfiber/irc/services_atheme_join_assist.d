module ircfiber.irc.services_atheme_join_assist;

import std.algorithm : canFind, endsWith, startsWith;
import std.ascii : isAlpha, isDigit;
import std.conv : to;
import std.string : indexOf;
import std.uni : icmp;
import vibe.data.json : Json;

import ircfiber.irc.services : ServiceFrame, ServiceFrameSpec, ServicesEndpoint, ServicesJoinRefusal,
    ServicesOperation, ServicesTransaction, registerServicesOperation;
import ircfiber.irc.services_operation : frameComplete, putServiceCapability, requireServicesRevision,
    serviceParam, servicesRevision;
import ircfiber.services.config : ServicesProvider;
import ircfiber.services.protocol : ServiceAction, ServiceStatus;

package void registerAthemeJoinAssistOperations() {
    auto adapter = new AthemeJoinAssistOperation;
    foreach (action; [ServiceAction.channelJoinAssist, ServiceAction.channelInvite,
            ServiceAction.channelUnbanSelf, ServiceAction.channelJoinWithKey])
        registerServicesOperation(ServicesProvider.atheme, action, adapter);
}

private struct Route {
    ServiceAction action;
    string command;
    /// Any one of these effective STATUS flags is sufficient (native CA_* checks).
    string flags;
}

private Route routeFor(string numeric) {
    switch (numeric) {
        case "473": return Route(ServiceAction.channelInvite, "INVITE", "i");
        case "474": return Route(ServiceAction.channelUnbanSelf, "UNBAN", "re");
        case "475": return Route(ServiceAction.channelJoinWithKey, "GETKEY", "i");
        default: return Route.init;
    }
}

private bool take(ref string text, string prefix) {
    if (!text.startsWith(prefix)) return false;
    text = text[prefix.length .. $];
    return true;
}

private bool bold(ref string text, out string field) {
    if (!take(text, "\x02")) return false;
    const end = text.indexOf('\x02');
    if (end <= 0) return false;
    field = text[0 .. end];
    text = text[end + 1 .. $];
    return true;
}

private bool pinned(const ref ServicesEndpoint endpoint) {
    // ptasks.c / mkserno.sh: package, server and git --short=20 build revision.
    enum pin = "bf55352ddf7ecdacc9c3f7058c5ba05f28887676";
    string versionText = endpoint.version_;
    take(versionText, "VERSION ");
    if (!take(versionText, "atheme-7.3.0-rc2 ")) return false;
    const endServer = versionText.indexOf(" :");
    if (!endpoint.server.length || endServer <= 0 || icmp(versionText[0 .. endServer], endpoint.server) != 0)
        return false;
    versionText = versionText[endServer + 2 .. $];
    const endRevision = versionText.indexOf(' ');
    return endRevision >= 20 && pin.startsWith(versionText[0 .. endRevision]);
}

private enum Help { unknown, absent, supported }
private alias Same = bool delegate(string, string);

/// Individual stock HELP, not HELP COMMANDS or an Anope syntax guess. In
/// particular chanserv/ban has a different UNBAN form from chanserv/unban_self.
private Help joinHelp(const ref ServiceFrame frame, string nick, string command, Same same) {
    if (!frameComplete(frame)) return Help.unknown;
    bool opened, headed, closed, absent, selfSyntax, otherSyntax;
    const heading = "Help for " ~ command ~ ":";
    const syntax = "Syntax: " ~ command ~ " <#channel>";
    const missing = "No such command " ~ command ~ ".";
    const noHelp = "No help available for " ~ command ~ ".";
    foreach (ref reply; frame.lines) {
        string line = reply.plain;
        if (!line.length || line == " ") continue;
        if (closed) return Help.unknown;
        if (!opened) {
            if (line == "Invalid " ~ nick ~ " command.") return Help.absent;
            if (!take(line, "***** ") || !line.endsWith(" Help *****")
                    || !same(line[0 .. $ - " Help *****".length], nick)) return Help.unknown;
            opened = true;
        } else if (line == "***** End of Help *****") closed = true;
        else if (line.startsWith("***** ")) return Help.unknown;
        else if (line == missing || line == noHelp) absent = true;
        else if (line.startsWith("Help for ")) {
            if (headed || line != heading) return Help.unknown;
            headed = true;
        } else if (line.startsWith("Syntax:")) {
            if (!headed) return Help.unknown;
            if (line == syntax && !selfSyntax) selfSyntax = true;
            else if (command != "BANSEARCH" || line != syntax ~ " <target>") otherSyntax = true;
        }
    }
    if (!closed) return Help.unknown;
    if (absent) return headed ? Help.unknown : Help.absent;
    if (headed && selfSyntax && !otherSyntax) return Help.supported;
    return headed && otherSyntax && !selfSyntax ? Help.absent : Help.unknown;
}

private string nativeRefusal(string text, string channel, Same same) {
    if (text == "You are not authorized to perform this operation.") return "access_denied";
    if (text == "You are not logged in.") return "not_identified";
    bool already = take(text, "You're already on ");
    string target;
    if (!bold(text, target) || !same(target, channel)) return "";
    if (already) return text == "." ? "already_in_channel" : "";
    switch (text) {
        case " is closed.": return "channel_closed";
        case " is not registered.": return "channel_unregistered";
        case " is currently empty.": return "channel_not_in_use";
        case " is not keyed.": return "channel_has_no_key";
        default: return "";
    }
}

private struct Authority {
    bool read;
    string flags;
    string refusal;
}

private Authority status(string text, string channel, Same same) {
    const refusal = nativeRefusal(text, channel, same);
    if (refusal.length) return Authority(false, "", refusal);
    string target, flags;
    if (take(text, "You have access flags ")) {
        if (!bold(text, flags) || flags.length < 2 || flags[0] != '+' || !take(text, " on ")) return Authority.init;
        char previous = 0;
        // bitmask_to_flags writes each effective flag once, in byte order.
        foreach (c; flags[1 .. $]) {
            if (!isAlpha(c) || c <= previous) return Authority.init;
            previous = c;
        }
    } else if (!take(text, "You have no special access to ") && !take(text, "You are banned from ")) {
        return Authority.init;
    }
    return bold(text, target) && same(target, channel) && text == "."
        ? Authority(true, flags) : Authority.init;
}

private string channelKey(string text, string channel, Same same) {
    string target;
    // Preserve the exact key bytes, not the formatting-stripped reply.
    return take(text, "Channel ") && bold(text, target) && same(target, channel)
            && take(text, " key is: ") ? text : "";
}

private enum UnbanReply { unknown, removed, noMatch }

private UnbanReply selfUnbanReply(string text, string channel, string nick, Same same) {
    const removed = take(text, "Unbanned ");
    string target, room;
    if ((!removed && !take(text, "No bans found matching ")) || !bold(text, target) || !same(target, nick)
            || !take(text, " on ") || !bold(text, room) || !same(room, channel)) return UnbanReply.unknown;
    if (!removed) return text == "." ? UnbanReply.noMatch : UnbanReply.unknown;
    if (!take(text, " (")) return UnbanReply.unknown;
    if (text == "1 ban removed).") return UnbanReply.removed;
    const gap = text.indexOf(' ');
    if (gap <= 0 || gap > 10 || text[0] == '0' || text[0 .. gap] == "1"
            || text[gap .. $] != " bans removed).") return UnbanReply.unknown;
    foreach (c; text[0 .. gap]) if (!isDigit(c)) return UnbanReply.unknown;
    return gap < 10 || text[0 .. gap] <= "4294967295" ? UnbanReply.removed : UnbanReply.unknown;
}

private bool selfInvited(const ref ServiceFrame frame, const ref ServicesEndpoint ep, string channel,
        string nick, Same same) {
    if (frame.lines.length != 1) return false;
    string room, reply = frame.lines[0].text;
    if (!take(reply, "You have been invited to ") || !bold(reply, room) || !same(room, channel) || reply != ".")
        return false;
    foreach (ref effect; frame.effects) {
        if (!effect.afterBody || effect.command != "INVITE" || effect.params.length != 2
                || !same(effect.params[0], nick) || !same(effect.params[1], channel)) continue;
        const bang = effect.prefix.indexOf('!');
        if (bang <= 0 || !same(effect.prefix[0 .. bang], ep.nick)) continue;
        const at = effect.prefix[bang + 1 .. $].indexOf('@');
        if (at > 0 && icmp(effect.prefix[bang + 1 .. bang + 1 + at], ep.ident) == 0
                && icmp(effect.prefix[bang + 2 + at .. $], ep.host) == 0) return true;
    }
    return false;
}

private final class AthemeJoinAssistOperation : ServicesOperation {
    bool supports(const ref ServicesEndpoint endpoint) { return pinned(endpoint); }

    void run(ServicesTransaction txn) {
        // Stock INVITE ignores any second argument; do not silently turn a
        // request to invite another user into an invitation for this client.
        if (serviceParam(txn, "targetNick").length)
            return txn.complete(ServiceStatus.unavailable, "unsupported_invite_target");
        const channel = serviceParam(txn, "channel");
        if (!channel.startsWith("#")) return txn.complete(ServiceStatus.unavailable, "unsupported_channel_type");
        const refusal = txn.refusedJoin(channel);
        const preview = txn.request.action == ServiceAction.channelJoinAssist;
        if (!refusal.serial)
            return txn.complete(preview ? ServiceStatus.unavailable : ServiceStatus.stale, "recent_join_refusal_required");
        const route = routeFor(refusal.code);
        if (!route.command.length || (!preview && txn.request.action != route.action))
            return txn.complete(ServiceStatus.rejected, "wrong_join_assistance");
        auto job = new JoinAssist(txn, refusal, route, preview);
        job.start();
    }
}

private final class JoinAssist {
    private ServicesTransaction txn;
    private ServicesJoinRefusal refusal;
    private Route route;
    private bool preview;
    private string nick;
    private ulong generation;
    private Help help, bansHelp;

    this(ServicesTransaction txn, ServicesJoinRefusal refusal, Route route, bool preview) {
        this.txn = txn;
        this.refusal = refusal;
        this.route = route;
        this.preview = preview;
        nick = txn.ownNick();
        generation = txn.capabilityGeneration();
    }

    private bool same(string a, string b) { return txn.sameNick(a, b); }

    private bool current() {
        return nick.length && same(nick, txn.ownNick()) && generation == txn.capabilityGeneration()
            && txn.refusedJoin(refusal.channel).serial == refusal.serial;
    }

    void start() {
        readHelp(route.command, (Help offered) {
            help = offered;
            if (!preview) {
                if (help != Help.supported) return authorize(Authority.init);
                return readStatus();
            }
            // This only advertises the diagnostic. The distinct BANSEARCH
            // action rechecks self-only HELP and sanitizes its own result.
            readHelp("BANSEARCH", (Help offered) {
                bansHelp = offered;
                if (help != Help.supported && bansHelp != Help.supported) return authorize(Authority.init);
                readStatus();
            });
        });
    }

    private void readHelp(string command, void delegate(Help) done) {
        read("HELP " ~ command, (ServiceFrame f) { done(joinHelp(f, txn.endpoint.nick, command, &same)); });
    }

    private void readStatus() {
        read("STATUS " ~ refusal.channel, (ServiceFrame f) {
            authorize(frameComplete(f) && f.lines.length == 1
                ? status(f.lines[0].text, refusal.channel, &same) : Authority.init);
        });
    }

    private void read(string body, void delegate(ServiceFrame) done) {
        if (!current()) return txn.complete(ServiceStatus.stale, "join_refusal_changed");
        if (!txn.fits(body)) return txn.complete(ServiceStatus.rejected, "wire_limit");
        ServiceFrameSpec spec;
        spec.bodies = [body];
        spec.preflight = &current;
        txn.frame(spec, (ServiceFrame f) {
            if (!current()) return txn.complete(ServiceStatus.stale, "join_refusal_changed");
            done(f);
        });
    }

    private void authorize(Authority authority) {
        string state = "unknown", reason = "authority_unverified";
        if (help == Help.absent) { state = "unsupported"; reason = "module_unavailable"; }
        else if (help == Help.unknown) reason = "help_unavailable";
        else if (authority.refusal.length || authority.read) {
            state = "denied";
            reason = authority.refusal.length ? authority.refusal : "access_denied";
            foreach (flag; route.flags) if (authority.flags.canFind(flag)) {
                state = "allowed";
                reason = "";
                break;
            }
        }
        if (!preview && state != "allowed")
            return txn.complete(state == "denied" ? ServiceStatus.rejected : ServiceStatus.unavailable, reason);
        const revision = servicesRevision(txn, Json([
            "channel": Json(refusal.channel), "numeric": Json(refusal.code), "serial": Json(refusal.serial.to!string),
            "nick": Json(nick), "generation": Json(generation.to!string), "authority": Json(authority.flags)
        ]));
        if (preview) {
            auto caps = Json.emptyObject;
            putServiceCapability(caps, route.action, state, reason);
            // BANSEARCH has no self ACL, but is refused on a closed channel.
            if (bansHelp == Help.supported && (authority.read || authority.refusal == "channel_unregistered"))
                putServiceCapability(caps, ServiceAction.channelBanSearch, "allowed");
            return txn.complete(ServiceStatus.confirmed, "", Json([
                "kind": Json("channelJoinAssist"), "channel": Json(refusal.channel)
            ]), revision, caps);
        }
        if (requireServicesRevision(txn, revision)) dispatch();
    }

    private void dispatch() {
        const body = route.command ~ " " ~ refusal.channel;
        if (!txn.fits(body)) return txn.complete(ServiceStatus.rejected, "wire_limit");
        if (!current() || !txn.claimJoinRefusal(refusal)) return txn.complete(ServiceStatus.stale, "join_refusal_changed");
        ServiceFrameSpec spec;
        spec.bodies = [body];
        spec.mutating = route.action != ServiceAction.channelJoinWithKey;
        spec.preflight = () => same(nick, txn.ownNick()) && generation == txn.capabilityGeneration()
            && txn.joinAssistCurrent();
        txn.frame(spec, &finish);
    }

    private void finish(ServiceFrame f) {
        if (!frameComplete(f) || f.lines.length != 1)
            return txn.complete(ServiceStatus.unconfirmed, "join_assistance_incomplete");
        if (!txn.joinAssistCurrent() || !same(nick, txn.ownNick()))
            return txn.complete(ServiceStatus.unconfirmed, "join_refusal_changed");
        const channel = refusal.channel;
        const text = f.lines[0].text;
        const denied = nativeRefusal(text, channel, &same);
        if (denied.length) return txn.complete(ServiceStatus.rejected, denied);
        switch (route.action) {
            case ServiceAction.channelInvite: {
                const ep = txn.endpoint;
                if (selfInvited(f, ep, channel, nick, &same)) return txn.joinAfterAssist();
                return txn.complete(ServiceStatus.unconfirmed, "self_invite_unconfirmed");
            }
            case ServiceAction.channelUnbanSelf:
                final switch (selfUnbanReply(text, channel, nick, &same)) {
                    case UnbanReply.removed: return txn.joinAfterAssist();
                    case UnbanReply.noMatch: return txn.complete(ServiceStatus.rejected, "no_matching_bans");
                    case UnbanReply.unknown: return txn.complete(ServiceStatus.unconfirmed, "self_unban_unconfirmed");
                }
            case ServiceAction.channelJoinWithKey:
                // No JSON, details, or history: only the existing private JOIN path.
                const key = channelKey(text, channel, &same);
                if (key.length && generation == txn.capabilityGeneration()) return txn.joinAfterAssist(key);
                return txn.complete(ServiceStatus.unconfirmed, "join_key_unrecognized");
            default: return txn.complete(ServiceStatus.unconfirmed, "wrong_join_assistance");
        }
    }
}

@("Atheme join help requires the pinned build and the native self form")
unittest {
    import ircfiber.irc.services : ServiceFrameOutcome, ServiceReplyLine;

    ServicesEndpoint ep;
    ep.server = "services.test";
    ep.version_ = "atheme-7.3.0-rc2 services.test :bf55352ddf7ecdacc9c3 AH [InspIRCd]";
    assert(pinned(ep));
    ep.version_ = "atheme-7.3.0-rc2 services.test :bf55352ddf7ecdacc9c3-dirty AH [InspIRCd]";
    assert(!pinned(ep));

    Same same = (a, b) => icmp(a, b) == 0;
    ServiceFrame f;
    f.outcome = ServiceFrameOutcome.completed;
    f.startFenced = f.endFenced = true;
    foreach (line; ["***** AtChan Help *****", "Help for UNBAN:", "Syntax: UNBAN <#channel>",
            "***** End of Help *****"]) {
        ServiceReplyLine reply;
        reply.plain = line;
        f.lines ~= reply;
    }
    assert(joinHelp(f, "AtChan", "UNBAN", same) == Help.supported);
    f.lines[2].plain = "Syntax: UNBAN <#channel> [nickname|hostmask]";
    assert(joinHelp(f, "AtChan", "UNBAN", same) != Help.supported);
    f.lines[2].plain = "Syntax: UNBAN <#channel>";
    f.endFenced = false;
    assert(joinHelp(f, "AtChan", "UNBAN", same) != Help.supported);
}

@("Atheme join effects require the exact live actor and failed channel")
unittest {
    import ircfiber.irc.services : ServiceEffect, ServiceReplyLine;

    Same same = (a, b) => icmp(a, b) == 0;
    enum statusForRoom = "You have access flags \x02+eir\x02 on \x02#ROOM\x02.";
    const proved = status(statusForRoom, "#room", same);
    assert(proved.read && proved.flags == "+eir");
    assert(!status(statusForRoom, "#other", same).read);
    assert(channelKey("Channel \x02#other\x02 key is: sensitive", "#room", same) == "");
    assert(channelKey("Channel \x02#ROOM\x02 key is: opaque-Wire.42", "#room", same) == "opaque-Wire.42");
    enum unban = "Unbanned \x02Alice\x02 on \x02#ROOM\x02 (2 bans removed).";
    assert(selfUnbanReply(unban, "#room", "Alice", same) == UnbanReply.removed);
    assert(selfUnbanReply(unban, "#room", "Bob", same) == UnbanReply.unknown);
    assert(selfUnbanReply("Unbanned \x02Alice\x02 on \x02#ROOM\x02 (2 ban removed).",
        "#room", "Alice", same) == UnbanReply.unknown);

    ServicesEndpoint ep;
    ep.nick = "AtChan";
    ep.ident = "channels";
    ep.host = "services.test";
    ServiceFrame f;
    ServiceReplyLine ack;
    ack.text = "You have been invited to \x02#ROOM\x02.";
    f.lines = [ack];
    ServiceEffect invite;
    invite.command = "INVITE";
    invite.params = ["Alice", "#room"];
    invite.prefix = "AtChan!channels@services.test";
    f.effects = [invite];
    assert(!selfInvited(f, ep, "#room", "Alice", same)); // Before our command.
    f.effects[0].afterBody = true;
    assert(selfInvited(f, ep, "#room", "Alice", same));
    f.effects[0].prefix = "AtChan!channels@wrong.test";
    assert(!selfInvited(f, ep, "#room", "Alice", same));
}
