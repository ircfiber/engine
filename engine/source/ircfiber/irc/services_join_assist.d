module ircfiber.irc.services_join_assist;

import std.conv : to;
import std.string : indexOf;
import std.uni : icmp;
import vibe.data.json : Json;

import ircfiber.irc.services : ServicesEndpoint, ServicesJoinRefusal, ServicesOperation,
    ServicesTransaction, ServicesWhois, ServiceEffect, ServiceFrame, ServiceFrameSpec,
    registerServicesOperation;
import ircfiber.irc.services_atheme_join_assist : registerAthemeJoinAssistOperations;
import ircfiber.irc.services_channel : resolveVerifiedChannelBot;
import ircfiber.irc.services_grammar : AnopeGrammar, candidateAnopeGrammar;
import ircfiber.irc.services_operation : HelpEvidence, frameComplete, putServiceCapability,
    readServicesActionHelp, requireServicesRevision, serviceParam, servicesRevision;
import ircfiber.services.config : ServiceId, ServicesProvider;
import ircfiber.services.protocol : ServiceAction, ServiceStatus;

private enum KEY_REPLY = "Key for channel \x02%s\x02 is \x02%s\x02.";
private enum NO_KEY = "Channel \x02%s\x02 has no key.";
private enum UNBAN_REPLY = "You have been unbanned from \x02%s\x02.";

void registerJoinAssistOperations() {
    enum provider = ServicesProvider.anope;
    registerServicesOperation(provider, ServiceAction.channelJoinAssist, new JoinAssistOperation);
    registerServicesOperation(provider, ServiceAction.channelJoinWithKey, new JoinAssistOperation);
    registerServicesOperation(provider, ServiceAction.channelUnbanSelf, new JoinAssistOperation);
    registerAthemeJoinAssistOperations();
}

/// The ordinary channel invite adapter hands its omitted-target form here.
void runJoinAssistInvite(ServicesTransaction txn) {
    runJoinAssist(txn);
}

private final class JoinAssistOperation : ServicesOperation {
    bool supports(const ref ServicesEndpoint endpoint) {
        return candidateAnopeGrammar(endpoint.version_).supported;
    }

    void run(ServicesTransaction txn) {
        runJoinAssist(txn);
    }
}

private ServiceAction actionForRefusal(string code) {
    switch (code) {
        case "473": return ServiceAction.channelInvite;
        case "474": return ServiceAction.channelUnbanSelf;
        case "475": return ServiceAction.channelJoinWithKey;
        default: return ServiceAction.channelJoinAssist;
    }
}

private void runJoinAssist(ServicesTransaction txn) {
    const channel = serviceParam(txn, "channel");
    const refusal = txn.refusedJoin(channel);
    const preview = txn.request.action == ServiceAction.channelJoinAssist;
    if (!refusal.serial)
        return txn.complete(preview ? ServiceStatus.unavailable : ServiceStatus.stale, "recent_join_refusal_required");
    const action = actionForRefusal(refusal.code);
    if (!preview && txn.request.action != action)
        return txn.complete(ServiceStatus.rejected, "wrong_join_assistance");
    auto grammar = candidateAnopeGrammar(txn.endpoint.version_);
    if (!grammar.supported) return txn.complete(ServiceStatus.unavailable, "unsupported_version");
    const revision = servicesRevision(txn, Json([
        "channel": Json(refusal.channel), "numeric": Json(refusal.code), "serial": Json(refusal.serial.to!string)
    ]));
    if (!preview && !requireServicesRevision(txn, revision)) return;
    readServicesActionHelp(txn, ServiceId.chanServ, action, (HelpEvidence help) {
        if (txn.refusedJoin(channel).serial != refusal.serial)
            return txn.complete(ServiceStatus.stale, "join_refusal_changed");
        if (preview) {
            auto caps = Json.emptyObject;
            const authorizedAtService = help.state == "allowed";
            putServiceCapability(caps, action, authorizedAtService ? "service_checked" : help.state,
                authorizedAtService ? "service_authorization_required" : help.reasonCode);
            txn.complete(ServiceStatus.confirmed, "", Json([
                "kind": Json("channelJoinAssist"), "channel": Json(refusal.channel)
            ]), revision, caps);
            return;
        }
        if (help.state != "allowed")
            return txn.complete(help.state == "denied" ? ServiceStatus.rejected : ServiceStatus.unavailable,
                help.reasonCode);
        if (action == ServiceAction.channelInvite) {
            // Anope sends the live INVITE from the assigned bot (if any),
            // otherwise the verified ChanServ endpoint.
            resolveVerifiedChannelBot(txn, refusal.channel, (ServicesWhois bot) {
                dispatchJoinAssist(txn, grammar, refusal, action, bot);
            });
        } else dispatchJoinAssist(txn, grammar, refusal, action, ServicesWhois.init);
    });
}

private void dispatchJoinAssist(ServicesTransaction txn, AnopeGrammar grammar, ServicesJoinRefusal refusal,
        ServiceAction action, ServicesWhois bot) {
    string command;
    switch (action) {
        case ServiceAction.channelInvite: command = "INVITE"; break;
        case ServiceAction.channelUnbanSelf: command = "UNBAN"; break;
        case ServiceAction.channelJoinWithKey: command = "GETKEY"; break;
        default: return txn.complete(ServiceStatus.rejected, "wrong_join_assistance");
    }
    const body = command ~ " " ~ refusal.channel;
    if (!txn.fits(body)) return txn.complete(ServiceStatus.rejected, "wire_limit");
    if (!txn.claimJoinRefusal(refusal)) return txn.complete(ServiceStatus.stale, "join_refusal_changed");
    ServiceFrameSpec spec;
    spec.bodies = [body];
    spec.mutating = action != ServiceAction.channelJoinWithKey;
    spec.preflight = () => txn.joinAssistCurrent();
    txn.frame(spec, (ServiceFrame frame) {
        if (!frameComplete(frame)) return txn.complete(ServiceStatus.unconfirmed, "join_assistance_incomplete");
        string[] captures;
        if (grammar.has("Access denied.", frame)) return txn.complete(ServiceStatus.rejected, "access_denied");
        if (action == ServiceAction.channelJoinWithKey) {
            if (grammar.matches(KEY_REPLY, frame, captures) && captures.length == 2
                    && captures[1].length && txn.sameNick(captures[0], refusal.channel)) {
                // Never pass the frame or captures to details, revisions, history or the browser.
                txn.joinAfterAssist(captures[1]);
            } else if (grammar.matches(NO_KEY, frame, captures) && captures.length == 1
                    && txn.sameNick(captures[0], refusal.channel)) {
                txn.complete(ServiceStatus.rejected, "channel_has_no_key");
            } else txn.complete(ServiceStatus.unconfirmed, "join_key_unrecognized");
        } else if (action == ServiceAction.channelUnbanSelf) {
            if (grammar.matches(UNBAN_REPLY, frame, captures) && captures.length == 1
                    && txn.sameNick(captures[0], refusal.channel)) txn.joinAfterAssist();
            else txn.complete(ServiceStatus.unconfirmed, "self_unban_unconfirmed");
        } else {
            const ep = txn.endpoint;
            foreach (ref effect; frame.effects) {
                if (effect.command != "INVITE" || effect.params.length != 2
                        || !txn.sameNick(effect.params[0], txn.ownNick())
                        || !txn.sameNick(effect.params[1], refusal.channel)) continue;
                if (prefixMatches(txn, effect, ep.nick, ep.ident, ep.host)
                        || (bot.complete && bot.present && prefixMatches(txn, effect, bot.nick, bot.ident, bot.host))) {
                    txn.joinAfterAssist();
                    return;
                }
            }
            txn.complete(ServiceStatus.unconfirmed, "self_invite_unconfirmed");
        }
    });
}

private bool prefixMatches(ServicesTransaction txn, const ref ServiceEffect effect,
        string nick, string ident, string host) {
    const prefix = effect.prefix;
    const bang = prefix.indexOf('!');
    if (bang <= 0 || !ident.length || !host.length || !txn.sameNick(prefix[0 .. bang], nick)) return false;
    const userHost = prefix[bang + 1 .. $];
    const at = userHost.indexOf('@');
    return at > 0 && userHost[0 .. at] == ident && icmp(userHost[at + 1 .. $], host) == 0;
}
