/**
 * Channel moderation as the live user: exact bans and mutes, kicks and
 * temporary status, each reviewed first and proven by the server's own event.
 *
 * Authority is the actor's current channel status, except that banning or
 * muting a person on the managed network goes only through ChanServ's no-kick
 * `BANMASK`/`MUTE`. The route is chosen before anything is sent and bound to
 * the review. A line is sent once; an outcome the server
 * did not state is `unconfirmed`, never retried and never tried another way.
 *
 * A confirmed ban names the exact 367 row (mask, setter, time) so its owner
 * can lift that entry and no other. IRC has no compare-and-set: another
 * operator can still act between the last read and our command's arrival.
 * Their events are checked for afterwards, and any overlap is `unconfirmed`.
 */
module ircfiber.irc.services_moderation;

import core.time : MonoTime, seconds;
import std.algorithm : canFind;
import std.conv : to;
import std.string : indexOf, join, split;
import std.uni : icmp, toLower;

import vibe.data.json : Json;

import ircfiber.irc.services : ChannelBanEntry, ServiceEffect, ServiceFrame, ServiceFrameKind, ServiceFrameSpec,
    ServiceLiveFrame, ServiceLiveSpec, ServicesActorState, ServicesTransaction, ServicesWhois,
    registerLiveModerationOperation;
import ircfiber.irc.services_atheme_moderation : ModeChange, athemeQuietMask, moderationModeChanges, runAthemeModeration;
import ircfiber.irc.services_channel : ModerationAccess, addModerationAkick, readModerationAccess,
    resolveVerifiedChannelBot;
import ircfiber.irc.services_grammar : AnopeGrammar, ServicesFamily, candidateAnopeGrammar, servicesFamily;
import ircfiber.irc.services_operation : HelpEvidence, ServiceSyntaxSpec, putServiceCapability,
    readServicesActionHelp, readServicesCommandHelp, requireServicesRevision, revisionMatches, serviceParam,
    servicesRevision;
import ircfiber.services.config : ServiceId, ServicesProvider;
import ircfiber.services.protocol : ServiceAction, ServiceStatus, accountIdentifier;

void registerModerationOperations() {
    foreach (action; [ServiceAction.channelModerationReview, ServiceAction.channelModerationApply,
            ServiceAction.channelModerationList, ServiceAction.channelModerationRemove])
        registerLiveModerationOperation(action, &runModeration);
}

private void runModeration(ServicesTransaction txn) {
    (new ModerationRun(txn)).start();
}

private enum BAN_SYNTAX = "channel [+expiry] {nick | mask} [reason]";
private enum LIST_FULL = "The %s list for %s is full.";
/// ChanServ states that end the search for a service route; anything else
/// (busy, timeout) is transient and must not silently select another route.
private immutable string[] NO_SERVICE = ["services_disabled", "untrusted_endpoint", "service_absent",
    "pin_mismatch", "unsupported_version", "help_unavailable", "adapter_unavailable"];

/// How a reviewed change reaches the server.
private enum Route { none, live, service }

private final class ModerationRun {
    private ServicesTransaction txn;
    private string channel, operation, nick, mask;
    private string ownPrefixes;
    private ulong generation, targetChanges;
    private ServicesWhois who;
    private string targetModes;
    private ChannelBanEntry[] bans;
    private bool bansRead;
    private string accountMask, hostMask;
    private Route route;
    private string routeReason;
    private bool autoKick;
    private AnopeGrammar grammar;
    private string claim;

    this(ServicesTransaction txn) {
        this.txn = txn;
        channel = param("channel");
        operation = param("operation");
        nick = param("targetNick");
        mask = param("mask");
    }

    private string param(string key) { return serviceParam(txn, key); }

    private void refuse(string reason) { txn.complete(ServiceStatus.rejected, reason); }
    private void unavailable(string reason) { txn.complete(ServiceStatus.unavailable, reason); }
    private void unproven(string reason) { txn.complete(ServiceStatus.unconfirmed, reason); }

    // ── Evidence ──────────────────────────────────────────────────────

    void start() {
        if (!txn.ownChannelStatus(channel, ownPrefixes)) return refuse("not_in_channel");
        // A live operator can review all matching bans and quiets together.
        // The gateway re-inspects the chosen row before an exact removal.
        if (operation == "unban" && outranks(ownPrefixes, 'h')) return startLive();
        const provider = txn.moderationProvider();
        const nativeApply = param("nativeAtheme") == "true";
        const person = nick.length && ["ban", "mute", "unban"].canFind(operation);
        const quiet = param("gatewayExpiry") != "true" && athemeQuietMask(mask) && (operation == "unban"
            || txn.request.action == ServiceAction.channelModerationList
            || txn.request.action == ServiceAction.channelModerationRemove);
        if ((person || quiet) && (provider == ServicesProvider.atheme || provider == ServicesProvider.auto_)) {
            txn.acquireChanServ((bool ok, string reason) {
                if (!ok) return unavailable(reason);
                const family = servicesFamily(txn.endpoint.version_);
                if (family == ServicesFamily.atheme) return runAthemeModeration(txn, &reserve);
                if (provider != ServicesProvider.auto_ || family == ServicesFamily.unknown)
                    return unavailable("version_unsupported");
                if (nativeApply) return changed("provider_changed");
                startLive();
            });
            return;
        }
        if (nativeApply) return changed("provider_changed");
        startLive();
    }

    private void startLive() {
        generation = txn.capabilityGeneration();
        targetChanges = txn.targetChanges;
        switch (txn.request.action) {
            case ServiceAction.channelModerationList: return readBans(&list);
            case ServiceAction.channelModerationRemove: return readBans(&remove);
            default: break;
        }
        // An apply names its subject; a reviewed nick keeps `mask` for the check.
        if (!nick.length) return readBans(&chooseRoute);
        txn.whois(nick, (ServicesWhois found) {
            if (!found.complete) return unavailable("target_unverified");
            if (!found.present || !txn.sameNick(found.nick, nick) || !found.ident.length || !found.host.length)
                return changed("target_offline");
            who = found;
            if (txn.targetChanges != targetChanges) return changed("target_changed");
            if (operation == "kick" || operation == "rank") {
                // The fence brings the roster up to date with this moment.
                txn.live(ServiceLiveSpec.init, (ServiceLiveFrame f) {
                    if (!f.complete) return unavailable(f.reason);
                    if (requireMember()) review();
                });
            } else if (operation == "unban" || requireMember()) {
                if (operation != "unban" && txn.isOwnNick(nick)) return refuse("self_target");
                readBans(&chooseRoute);
            }
        });
    }

    /// The reviewed person is no longer there: stale for a change, a plain
    /// refusal for a first look.
    private void changed(string reason) {
        txn.complete(txn.request.action == ServiceAction.channelModerationReview
            ? ServiceStatus.rejected : ServiceStatus.stale, reason);
    }

    private bool requireMember() {
        string prefixes;
        if (!txn.channelMember(channel, nick, prefixes)) {
            changed("target_not_in_channel");
            return false;
        }
        targetModes = lettersOf(prefixes);
        return true;
    }

    private void readBans(void delegate() next) {
        ServiceLiveSpec spec;
        spec.line = "MODE " ~ channel ~ " b";
        spec.banList = channel;
        txn.live(spec, (ServiceLiveFrame f) {
            if (!f.complete) return unavailable(f.reason);
            bansRead = f.listed;
            bans = f.bans;
            next();
        });
    }

    /// Still the evidence this change was reviewed against.
    private bool current(char needs) {
        string mine, theirs;
        return txn.capabilityGeneration() == generation && txn.targetChanges == targetChanges
            && txn.ownChannelStatus(channel, mine) && (needs == '\0' || outranks(mine, needs))
            // A demotion can leave us able to voice, but below this target.
            && (operation != "rank" || mine == ownPrefixes || !param("modeChange").length)
            && (!nick.length || txn.channelMember(channel, nick, theirs) && lettersOf(theirs) == targetModes);
    }

    // ── Server vocabulary ─────────────────────────────────────────────

    private bool statusModes(out string modes, out string symbols) {
        const p = txn.isupport("PREFIX");
        const close = p.indexOf(')');
        if (p.length < 4 || p[0] != '(' || close < 0 || p.length - close - 1 != close - 1) return false;
        modes = p[1 .. close];
        symbols = p[close + 1 .. $];
        return true;
    }

    private string lettersOf(string prefixes) {
        string modes, symbols, result;
        if (!statusModes(modes, symbols)) return "";
        foreach (i, s; symbols) if (prefixes.canFind(s)) result ~= modes[i];
        return result;
    }

    /// `prefixes` hold status at least as high as mode `needs` (or, on a
    /// server without it, channel operator).
    private bool outranks(string prefixes, char needs) {
        string modes, symbols;
        if (!statusModes(modes, symbols)) return false;
        auto at = modes.indexOf(needs);
        if (at < 0) at = modes.indexOf('o');
        foreach (i, s; symbols) if (cast(ptrdiff_t) i <= at && prefixes.canFind(s)) return true;
        return false;
    }

    private bool extbans(out string prefix, out string letters, out string[] accounts) {
        const ext = txn.isupport("EXTBAN");
        const comma = ext.indexOf(',');
        if (comma < 0) return false;
        prefix = ext[0 .. comma];
        letters = ext[comma + 1 .. $];
        foreach (name; txn.isupport("ACCOUNTEXTBAN").split(",")) if (isName(name)) accounts ~= name;
        return true;
    }

    /// The exact text the server will list. A server may rewrite one spelling
    /// of an extban into another, so a spelling needs proof: ours is
    /// configured to keep names, a single advertised one has no alternative,
    /// and one the list already shows survived the server unchanged.
    private void predictMasks() {
        string prefix, letters;
        string[] accounts;
        const known = extbans(prefix, letters, accounts);
        const ours = txn.managed() && !prefix.length && accounts.canFind("account");
        string account;
        if (ours) account = "account";
        else if (accounts.length == 1) account = accounts[0];
        else foreach (name; accounts) if (listed(prefix ~ name ~ ":")) { account = name; break; }
        string outer;
        if (operation == "mute") {
            // `mute` is an acting extban of an empty prefix (InspIRCd).
            if (known && !prefix.length && letters.canFind('m')) {
                if (ours) outer = "mute:";
                else foreach (name; ["mute:", "m:"]) if (listed(name)) { outer = name; break; }
            }
            if (!outer.length) return;
        }
        if (known && account.length && who.account.length) {
            try {
                accountIdentifier(who.account);
                accountMask = outer ~ prefix ~ account ~ ":" ~ who.account;
            } catch (Exception) {}
        }
        if (!who.host.canFind('*') && !who.host.canFind('?')) hostMask = outer ~ "*!*@" ~ who.host;
    }

    private bool listed(string start) {
        foreach (ref b; bans) {
            auto m = b.mask;
            if (m.length > start.length && m[0 .. start.length] == start) return true;
            // An account may only appear inside a mute.
            const inner = m.indexOf(':');
            if (inner > 0 && (m[0 .. inner] == "m" || m[0 .. inner] == "mute")) {
                m = m[inner + 1 .. $];
                if (m.length > start.length && m[0 .. start.length] == start) return true;
            }
        }
        return false;
    }

    /// One spelling for masks the server treats as the same entry.
    private string canonical(string text) {
        string prefix, letters;
        string[] accounts;
        if (!extbans(prefix, letters, accounts)) return text;
        const at = text.indexOf(':');
        if (at <= cast(ptrdiff_t) prefix.length || text[0 .. prefix.length] != prefix
                || !isName(text[prefix.length .. at])) return text;
        const name = text[prefix.length .. at];
        if (accounts.canFind(name)) return "account:" ~ text[at + 1 .. $];
        if (!prefix.length && (name == "m" || name == "mute")) return "mute:" ~ canonical(text[at + 1 .. $]);
        return text;
    }

    private bool sameMask(string a, string b) { return txn.sameNick(canonical(a), canonical(b)); }

    /// Entries for exactly the reviewed person or mask.
    private ChannelBanEntry[] matching() {
        ChannelBanEntry[] result;
        foreach (ref b; bans) {
            bool hit;
            if (!nick.length) hit = operation == "unban" ? b.mask == mask : sameMask(b.mask, mask);
            else if (operation == "unban") {
                auto m = canonical(b.mask);
                if (m.length > 5 && m[0 .. 5] == "mute:") m = m[5 .. $];
                hit = who.account.length && txn.sameNick(m, "account:" ~ who.account)
                    || txn.sameNick(m, "*!*@" ~ who.host);
            } else hit = accountMask.length && sameMask(b.mask, accountMask)
                || hostMask.length && sameMask(b.mask, hostMask);
            if (hit) result ~= b;
        }
        return result;
    }

    // ── Route ─────────────────────────────────────────────────────────

    private bool identified() {
        const actor = txn.actor;
        return actor.state == ServicesActorState.account && actor.account.length > 0;
    }

    private void chooseRoute() {
        if (nick.length) predictMasks();
        const changing = operation == "ban" || operation == "mute";
        // Without its ChanServ command this is refused, never sent as a raw +b.
        const serviceOnly = txn.managed() && changing && nick.length > 0;
        const live = !serviceOnly && outranks(ownPrefixes, 'h');
        void settle(bool service, string reason) {
            route = service ? Route.service : live ? Route.live : Route.none;
            routeReason = route != Route.none ? "" : reason.length ? reason : "channel_operator_required";
            if (!bansRead) {
                route = Route.none;
                routeReason = "ban_list_unreadable";
            }
            review();
        }
        if (!bansRead || !identified()) return settle(false, serviceOnly ? "identification_required" : "");
        // An explicit mask or a removal needs ChanServ only for an actor
        // without live status.
        const wantsService = txn.managed() && !live;
        const wantsAutoKick = operation == "ban" && nick.length > 0;
        if (!wantsService && !wantsAutoKick) return settle(false, "");
        reachChanServ((ModerationAccess access) {
            if (!access.read) {
                if (wantsService && !NO_SERVICE.canFind(access.reason)) return unavailable(access.reason);
                return settle(false, serviceOnly ? access.reason : "");
            }
            if (!access.granted)
                return settle(false, !serviceOnly ? "" : access.registered ? "access_denied" : "channel_unregistered");
            void route_() {
                if (!wantsService) return settle(false, "");
                if (operation == "unban") return settle(true, "");
                readServicesCommandHelp(txn, ServiceId.chanServ,
                    ServiceSyntaxSpec(operation == "mute" ? "MUTE" : "BANMASK", BAN_SYNTAX), (HelpEvidence h) {
                        if (h.state != "allowed" && h.state != "denied" && !NO_SERVICE.canFind(h.reasonCode))
                            return unavailable(h.reasonCode);
                        settle(h.state == "allowed", serviceOnly ? h.reasonCode : "");
                    });
            }
            if (!wantsAutoKick) return route_();
            readServicesActionHelp(txn, ServiceId.chanServ, ServiceAction.channelAkickAdd, (HelpEvidence h) {
                autoKick = h.state == "allowed";
                route_();
            });
        });
    }

    /// Verified ChanServ with what it says about the actor here.
    private void reachChanServ(void delegate(ModerationAccess) done) {
        txn.acquireChanServ((bool ok, string reason) {
            if (!ok) return done(ModerationAccess(false, false, false, reason));
            grammar = candidateAnopeGrammar(txn.endpoint.version_);
            if (!grammar.supported) return done(ModerationAccess(false, false, false, "unsupported_version"));
            readModerationAccess(txn, channel, done);
        });
    }

    // ── Review ────────────────────────────────────────────────────────

    private static Json rows(const ChannelBanEntry[] entries) {
        auto result = Json.emptyArray;
        foreach (ref e; entries)
            result ~= Json(["mask": Json(e.mask), "setBy": Json(e.setBy), "setAt": Json(e.setAt)]);
        return result;
    }

    private bool mayRemoveStatus() {
        // The target may not hold more than the actor.
        string modes, symbols, theirs;
        if (!statusModes(modes, symbols) || !txn.channelMember(channel, nick, theirs)) return false;
        foreach (i, s; symbols) {
            if (ownPrefixes.canFind(s)) return true;
            if (theirs.canFind(s)) return false;
        }
        return false;
    }

    private string settableStatus() {
        string modes, symbols, result;
        if (!statusModes(modes, symbols)) return "";
        foreach (m; "ohv")
            if (modes.canFind(m) && outranks(ownPrefixes, m == 'v' ? 'h' : 'o')) result ~= m;
        return result;
    }

    private void review() {
        auto data = Json(["kind": Json("channelModeration"), "channel": Json(channel),
            "operation": Json(operation), "canAlways": Json(false)]);
        auto entries = matching();
        auto basis = Json(["channel": Json(channel), "operation": Json(operation)]);
        if (nick.length) {
            data["targetNick"] = Json(nick);
            basis["target"] = Json([Json(nick), Json(who.ident), Json(who.host), Json(who.account)]);
        } else {
            data["mask"] = Json(mask);
            basis["mask"] = Json(mask);
        }
        string state = "allowed", reason;
        ServiceAction next = ServiceAction.channelModerationApply;
        if (operation == "kick" || operation == "rank") {
            data["currentModes"] = Json(targetModes);
            basis["currentModes"] = Json(targetModes);
            if (operation == "rank") {
                data["supportedModes"] = Json(settableStatus());
                if (!settableStatus().length) reason = "channel_operator_required";
            } else if (txn.isOwnNick(nick)) reason = "self_target";
            else if (!outranks(ownPrefixes, 'h')) reason = "channel_operator_required";
            else if (!mayRemoveStatus()) reason = "target_outranks_actor";
            if (reason.length) state = "denied";
        } else {
            data["entries"] = rows(entries);
            basis["entries"] = rows(entries);
            basis["route"] = Json(route.to!string);
            basis["masks"] = Json([Json(accountMask), Json(hostMask)]);
            if (operation == "unban") next = ServiceAction.channelModerationRemove;
            else {
                if (accountMask.length) data["accountMask"] = Json(accountMask);
                if (hostMask.length) data["hostMask"] = Json(hostMask);
                if (!nick.length) data["canAlways"] = Json(true);
                if (autoKick) data["alwaysKicks"] = Json(true);
            }
            if (route == Route.none) { state = "denied"; reason = routeReason; }
            else if (nick.length && next == ServiceAction.channelModerationApply
                    && !accountMask.length && !hostMask.length) {
                state = "unsupported";
                reason = "exact_mask_unproven";
            } else if (route == Route.service) { state = "service_checked"; reason = "service_authorization_required"; }
        }
        Json caps;
        putServiceCapability(caps, next, state, reason);
        const revision = servicesRevision(txn, basis);
        if (txn.request.action == ServiceAction.channelModerationReview)
            return txn.complete(ServiceStatus.confirmed, "", data, revision, caps);
        if (!requireServicesRevision(txn, revision, data, caps)) return;
        if (operation == "kick" || operation == "rank") {
            if (state != "allowed") return refuse(reason);
            if (operation == "kick") kick();
            else rank();
        } else ban();
    }

    // ── One mutating channel command ──────────────────────────────────

    private void send(string line, char needs, void delegate(ServiceLiveFrame) done) {
        if (!txn.fitsLive(line)) return refuse("line_too_long");
        ServiceLiveSpec spec;
        spec.line = line;
        spec.mutating = true;
        spec.preflight = () => current(needs);
        txn.live(spec, done);
    }

    /// No effect of ours was seen: only the server's own refusal makes that
    /// certain.
    private void noEffect(const ref ServiceLiveFrame f) {
        if (!f.complete) return unproven(f.reason);
        foreach (ref e; f.events) {
            if (!e.afterBody) continue;
            const reason = refusalReason(e.command);
            if (!reason.length) continue;
            foreach (p; e.params)
                if (txn.sameNick(p, channel) || nick.length && txn.sameNick(p, nick)) return refuse(reason);
        }
        unproven("effect_not_observed");
    }

    private ModeChange[] modeChanges(const ServiceEffect[] events) {
        string status, symbols;
        statusModes(status, symbols);
        return moderationModeChanges(txn, channel, status, events);
    }

    private bool byActor(string prefix) { return txn.isOwnNick(nickOf(prefix)); }

    // ── Kick and temporary status ─────────────────────────────────────

    private void kick() {
        const reason = param("reason");
        const limit = txn.isupport("KICKLEN");
        if (limit.length) {
            try if (reason.length > limit.to!size_t) return refuse("reason_too_long");
            catch (Exception) {}
        }
        send("KICK " ~ channel ~ " " ~ nick ~ (reason.length ? " :" ~ reason : ""), 'h', (ServiceLiveFrame f) {
            foreach (ref e; f.events)
                if (e.command == "KICK" && e.afterBody && e.params.length >= 2 && byActor(e.prefix)
                        && txn.sameNick(e.params[0], channel) && txn.sameNick(e.params[1], nick))
                    return done_("");
            noEffect(f);
        });
    }

    private void done_(string modes) {
        auto data = Json(["kind": Json("channelModeration"), "channel": Json(channel),
            "operation": Json(operation), "targetNick": Json(nick)]);
        if (operation == "rank") data["currentModes"] = Json(modes);
        txn.complete(ServiceStatus.confirmed, "", data);
    }

    /// A signed change touches just one status. A replacement rank grants the
    /// chosen status and takes only higher ones among o and h.
    private void rank() {
        const change = param("modeChange");
        string add, remove_;
        if (change.length) {
            const held = targetModes.canFind(change[1]);
            if (change[0] == '+' && !held) add = change[1 .. $];
            if (change[0] == '-' && held) remove_ = change[1 .. $];
        } else {
            const chosen = param("rank");
            enum LADDER = "ohv";
            const at = chosen == "none" ? LADDER.length : LADDER.indexOf(chosen[0]);
            // Without the full prefix run a hidden lower status could not be kept.
            if (at > 0 && !txn.hasCapability("multi-prefix")) return unavailable("multi_prefix_required");
            foreach (i, m; LADDER) {
                if (i < at && targetModes.canFind(m)) remove_ ~= m;
                else if (i == at && !targetModes.canFind(m)) add ~= m;
            }
        }
        const count = add.length + remove_.length;
        if (!count) return refuse("already_set");
        const may = settableStatus();
        const flags = change.length ? change[1 .. $] : add ~ remove_;
        foreach (m; flags) if (!may.canFind(m)) return refuse("channel_operator_required");
        if ((change.length || remove_.length) && !txn.isOwnNick(nick) && !mayRemoveStatus())
            return refuse("target_outranks_actor");
        if (change.length && add.length && targetModes.length && !txn.hasCapability("multi-prefix")) {
            // NAMES may show only the highest status, in negotiated PREFIX order.
            string modes, symbols;
            statusModes(modes, symbols);
            if (modes.indexOf(targetModes[0]) < modes.indexOf(add[0])) return unavailable("multi_prefix_required");
        }
        const limit = txn.isupport("MODES");
        if (limit.length) {
            try if (count > limit.to!size_t) return unavailable("mode_limit");
            catch (Exception) {}
        }
        auto line = "MODE " ~ channel ~ " " ~ (add.length ? "+" ~ add : "") ~ (remove_.length ? "-" ~ remove_ : "");
        foreach (_; 0 .. count) line ~= " " ~ nick;
        send(line, flags == "v" ? 'h' : 'o', (ServiceLiveFrame f) {
            auto held = targetModes;
            size_t mine;
            bool gone, conflict;
            foreach (ref e; f.events)
                if (e.command == "KICK" ? e.params.length > 1 && txn.sameNick(e.params[1], nick)
                        : (e.command == "PART" || e.command == "QUIT" || e.command == "NICK")
                            && txn.sameNick(nickOf(e.prefix), nick)) gone = true;
            foreach (ref m; modeChanges(f.events)) {
                if (!txn.sameNick(m.param, nick) || !m.afterBody) continue;
                if (byActor(m.by) && (m.adding ? add : remove_).canFind(m.mode)) ++mine;
                else if (change.length) conflict = true;
                held = without(held, m.mode) ~ (m.adding ? [m.mode].idup : "");
            }
            if (!mine) return noEffect(f);
            bool exact = f.complete && !gone && !conflict && mine == count;
            const expected = targetModes ~ add;
            foreach (m; expected ~ held)
                if (held.canFind(m) != (!remove_.canFind(m) && expected.canFind(m))) exact = false;
            if (!exact) return unproven("partial_effect");
            done_(held);
        });
    }

    // ── Ban and mute ──────────────────────────────────────────────────

    private void ban() {
        if (operation == "mute" && param("durationSec") == "0") return refuse("invalid_duration");
        if (param("durationSec") != "0" && param("reason").length) return refuse("invalid_reason");
        const subject = param("subject");
        const exact = subject == "account" ? accountMask : subject == "host" ? hostMask : mask;
        if (!exact.length) return refuse("subject_unavailable");
        // The reviewed text, when sent, must be what we computed again.
        if (mask.length && mask != exact) return txn.complete(ServiceStatus.stale, "mask_changed");
        if (param("durationSec") == "0" && nick.length) return always(subject);
        if (route == Route.none) return refuse(routeReason);
        foreach (ref b; bans) if (sameMask(b.mask, exact)) return refuse("already_set");
        if (route == Route.live) {
            send("MODE " ~ channel ~ " +b " ~ exact, 'h', (ServiceLiveFrame f) {
                string setter;
                if (soleBan(modeChanges(f.events), exact, &byActor, setter)) return proveEntry(exact, setter);
                foreach (ref m; modeChanges(f.events))
                    if (m.afterBody && m.mode == 'b' && sameMask(m.param, exact)) return unproven("effect_ambiguous");
                noEffect(f);
            });
            return;
        }
        if (!reserve(exact)) return unavailable("moderation_busy");
        const inner = operation == "mute" ? exact["mute:".length .. $] : exact;
        sendService((operation == "mute" ? "MUTE " : "BANMASK ") ~ channel ~ " " ~ inner, true, exact);
    }

    /// Exactly one change to this entry, ours by its source and exact text.
    private bool soleBan(const ModeChange[] changes, string exact, bool delegate(string) ours, out string setter) {
        size_t touched;
        bool good;
        foreach (ref m; changes) {
            if (m.mode != 'b' || !sameMask(m.param, exact)) continue;
            ++touched;
            good = m.afterBody && m.adding && m.param == exact && ours(m.by);
            setter = m.by;
        }
        return touched == 1 && good;
    }

    private void proveEntry(string exact, string setter, string serviceServer = "") {
        ServiceLiveSpec spec;
        spec.line = "MODE " ~ channel ~ " b";
        spec.banList = channel;
        txn.live(spec, (ServiceLiveFrame f) {
            if (!f.complete || !f.listed) return unproven(f.reason.length ? f.reason : "ban_list_unreadable");
            const(ChannelBanEntry)* found;
            size_t rows_;
            foreach (ref b; f.bans) if (sameMask(b.mask, exact)) { ++rows_; found = &b; }
            foreach (ref m; modeChanges(f.events))
                if (m.mode == 'b' && sameMask(m.param, exact)) return unproven("entry_replaced");
            if (rows_ != 1 || found.mask != exact || !setBy(found.setBy, setter, serviceServer))
                return unproven("readback_mismatch");
            txn.complete(ServiceStatus.confirmed, "", Json(["kind": Json("channelModerationEntry"),
                "channel": Json(channel), "mask": Json(found.mask), "setBy": Json(found.setBy),
                "setAt": Json(found.setAt)]));
        });
    }

    /// InspIRCd records a remote service's server in 367 even when MODE names
    /// the service itself. Accept that label only after a verified service MODE;
    /// preserve the actual 367 label for later exact removal.
    private bool setBy(string listed, string prefix, string serviceServer) {
        if (listed.canFind('!')) return icmp(listed, prefix) == 0;
        return txn.sameNick(listed, nickOf(prefix)) || (serviceServer.length && icmp(listed, serviceServer) == 0);
    }

    private void always(string subject) {
        if (!autoKick) return refuse("always_unsupported");
        const target = subject == "account" ? who.account : hostMask;
        addModerationAkick(txn, channel, target, param("reason"), () => current('\0'),
            (ServiceStatus status, string reason) {
                if (status != ServiceStatus.confirmed) return txn.complete(status, reason);
                txn.complete(status, "", Json(["kind": Json("channelModerationAlways"), "channel": Json(channel),
                    "mask": Json(target), "targetNick": Json(nick)]));
            });
    }

    /// Runs one ChanServ command whose only proof is the exact MODE it causes,
    /// sent by ChanServ or the channel's verified bot. Services stack modes and
    /// may send them after answering, so the frame waits for the event.
    private void sendService(string body, bool adding, string exact) {
        if (!txn.fits(body)) return refuse("line_too_long");
        resolveVerifiedChannelBot(txn, channel, (ServicesWhois bot) {
            const ep = txn.endpoint;
            bool ours(string prefix) {
                return icmp(prefix, ep.nick ~ "!" ~ ep.ident ~ "@" ~ ep.host) == 0
                    || bot.complete && bot.present
                        && icmp(prefix, bot.nick ~ "!" ~ bot.ident ~ "@" ~ bot.host) == 0;
            }
            ServiceFrameSpec spec;
            spec.bodies = [body];
            spec.kind = ServiceFrameKind.observe;
            spec.mutating = true;
            spec.preflight = () => current('\0');
            spec.terminal = (const ref ServiceFrame f) {
                if (serviceRefusal(f).length) return true;
                foreach (ref m; modeChanges(f.effects))
                    if (m.afterBody && m.mode == 'b' && m.adding == adding && sameMask(m.param, exact)) return true;
                return false;
            };
            txn.frame(spec, (ServiceFrame f) {
                auto changes = modeChanges(f.effects);
                bool touched;
                foreach (ref m; changes) if (m.mode == 'b' && sameMask(m.param, exact)) touched = true;
                if (!touched) {
                    const reason = serviceRefusal(f);
                    if (reason.length && f.endFenced && !f.ambiguous) return refuse(reason);
                    return unproven("effect_not_observed");
                }
                string setter;
                if (adding) {
                    if (!soleBan(changes, exact, &ours, setter)) return unproven("effect_ambiguous");
                    return proveEntry(exact, setter, ep.server);
                }
                proveRemoval(changes, &ours);
            });
        });
    }

    private string serviceRefusal(const ref ServiceFrame f) {
        foreach (pair; [["Access denied.", "access_denied"],
                ["Channel \x02%s\x02 isn't registered.", "channel_unregistered"],
                ["Channel \x02%s\x02 doesn't exist.", "channel_not_in_use"],
                [LIST_FULL, "ban_list_full"]])
            if (grammar.has(pair[0], f)) return pair[1];
        return "";
    }

    // ── One reservation per entry ─────────────────────────────────────

    /// ChanServ answers a second identical ban exactly like the first, but
    /// only one MODE follows. Actors on this engine must not both claim it.
    private bool reserve(string exact) {
        const key = (txn.isupport("NETWORK") ~ "\n" ~ channel ~ "\n" ~ canonical(exact)).toLower;
        const now = MonoTime.currTime;
        synchronized (reservationLock) {
            if (auto until = key in reservations) if (*until > now) return false;
            foreach (old; reservations.keys) if (reservations[old] <= now) reservations.remove(old);
            reservations[key] = now + 90.seconds;
        }
        claim = key;
        // An uncertain effect may still arrive: keep it reserved until it
        // expires. A proven one may not have reached another actor's socket yet.
        txn.onFinish((ServiceStatus status) {
            if (status == ServiceStatus.unconfirmed) return;
            synchronized (reservationLock) {
                if (status == ServiceStatus.confirmed) reservations[claim] = MonoTime.currTime + 5.seconds;
                else reservations.remove(claim);
            }
        });
        return true;
    }

    // ── List and exact removal ────────────────────────────────────────

    private ChannelBanEntry[] listFor(string filter) {
        if (!filter.length) return bans;
        ChannelBanEntry[] result;
        foreach (ref b; bans) if (b.mask == filter) result ~= b;
        return result;
    }

    private string listRevision(string filter) {
        return servicesRevision(txn, Json(["list": Json(channel), "mask": Json(filter), "entries": rows(listFor(filter))]));
    }

    private Json listView(string filter) {
        return Json(["kind": Json("channelModerationList"), "channel": Json(channel),
            "entries": rows(listFor(filter))]);
    }

    private void list() {
        if (!bansRead) return unavailable("ban_list_unreadable");
        txn.complete(ServiceStatus.confirmed, "", listView(mask), listRevision(mask));
    }

    private void remove() {
        if (!bansRead) return unavailable("ban_list_unreadable");
        const setter = param("setBy");
        const time = param("setAt");
        const narrow = listRevision(mask);
        bool present, exact;
        foreach (ref b; listFor(mask)) {
            present = true;
            if (b.setBy == setter && b.setAt.to!string == time) exact = true;
        }
        if (!exact)
            return txn.complete(ServiceStatus.stale, present ? "entry_changed" : "entry_absent", listView(mask), narrow);
        if (!revisionMatches(txn.request.expectedRevision, narrow)
                && !revisionMatches(txn.request.expectedRevision, listRevision("")))
            return txn.complete(ServiceStatus.stale, "revision_changed", listView(mask), narrow);
        if (outranks(ownPrefixes, 'h')) {
            send("MODE " ~ channel ~ " -b " ~ mask, 'h', (ServiceLiveFrame f) {
                auto changes = modeChanges(f.events);
                foreach (ref m; changes) if (m.mode == 'b' && sameMask(m.param, mask)) return proveRemoval(changes, &byActor);
                noEffect(f);
            });
            return;
        }
        if (!txn.managed() || !identified()) return refuse("channel_operator_required");
        // ChanServ matches `SET -b` as a pattern: only when nothing else on
        // the list fits is it a removal of this one entry.
        foreach (ref b; bans)
            if (b.mask != mask && glob(canonical(mask).toLower, canonical(b.mask).toLower))
                return refuse("removal_not_exact");
        reachChanServ((ModerationAccess access) {
            if (!access.read)
                return NO_SERVICE.canFind(access.reason) ? refuse("channel_operator_required") : unavailable(access.reason);
            if (!access.granted) return refuse("channel_operator_required");
            readServicesCommandHelp(txn, ServiceId.chanServ, ServiceSyntaxSpec("MODE", "channel SET modes"),
                (HelpEvidence h) {
                    if (h.state != "allowed") return h.state == "denied" ? refuse("access_denied") : unavailable(h.reasonCode);
                    sendService("MODE " ~ channel ~ " SET -b " ~ mask, false, mask);
                });
        });
    }

    private void proveRemoval(const ModeChange[] changes, bool delegate(string) ours) {
        size_t touched;
        bool good, extra;
        foreach (ref m; changes) {
            if (m.mode != 'b') continue;
            if (sameMask(m.param, mask)) {
                ++touched;
                good = m.afterBody && !m.adding && ours(m.by);
            } else if (m.afterBody && !m.adding && ours(m.by)
                    && glob(canonical(mask).toLower, canonical(m.param).toLower)) extra = true;
        }
        if (extra) return unproven("additional_entries_removed");
        if (touched != 1 || !good) return unproven("entry_replaced");
        const setter = param("setBy");
        const time = param("setAt");
        readBans(() {
            if (!bansRead) return unproven("ban_list_unreadable");
            foreach (ref b; bans)
                if (b.mask == mask && b.setBy == setter && b.setAt.to!string == time) return unproven("readback_mismatch");
            txn.complete(ServiceStatus.confirmed, "", Json(["kind": Json("channelModerationRemoved"),
                "channel": Json(channel), "mask": Json(mask), "setBy": Json(setter), "setAt": Json(time.to!long)]));
        });
    }
}

private __gshared MonoTime[string] reservations;
private __gshared Object reservationLock;
shared static this() { reservationLock = new Object; }

/// The server's own refusal of a MODE or KICK; "" for any other numeric.
private string refusalReason(string code) @safe pure nothrow @nogc {
    switch (code) {
        case "401": return "target_offline";
        case "403": case "442": return "not_in_channel";
        case "441": return "target_not_in_channel";
        case "472": case "501": return "mode_unsupported";
        case "478": return "ban_list_full";
        case "481": case "482": case "485": return "channel_operator_required";
        case "484": return "target_protected";
        case "696": return "invalid_mask";
        case "697": return "already_set";
        case "698": return "entry_absent";
        default: return "";
    }
}

private string nickOf(string prefix) @safe pure nothrow {
    foreach (i, char c; prefix) if (c == '!') return prefix[0 .. i];
    return prefix;
}

private bool isName(string s) @safe pure nothrow @nogc {
    foreach (char c; s) if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z')) return false;
    return s.length > 0;
}

private string without(string modes, char mode) @safe pure nothrow {
    string result;
    foreach (char c; modes) if (c != mode) result ~= c;
    return result;
}

/// `*` and `?` only, over bytes, as services match masks.
private bool glob(string pattern, string text) @safe pure nothrow @nogc {
    size_t p, t, star = size_t.max, mark;
    while (t < text.length) {
        if (p < pattern.length && pattern[p] == '*') { star = p++; mark = t; }
        else if (p < pattern.length && (pattern[p] == '?' || pattern[p] == text[t])) { ++p; ++t; }
        else if (star != size_t.max) { p = star + 1; t = ++mark; }
        else return false;
    }
    while (p < pattern.length && pattern[p] == '*') ++p;
    return p == pattern.length;
}
