/**
 * ChanServ operation adapters for Atheme 7.2 and 7.3 (channel* actions).
 *
 * Grammar authority: `modules/chanserv/{info,status,flags,template,topic,why,
 * akick,register,set_*,antiflood,sync,recover,bansearch,clone,help}.c` and `libathemecore/{account,flags,
 * commandtree,commandhelp,services}.c` of both releases. Only the command and
 * reply grammar is used here. Replies are read in English; an account with
 * another `SET LANGUAGE` reads as unrecognised, never as a guess.
 *
 * How Atheme differs from Anope, as far as these adapters go:
 *  - one access system: FLAGS letters. There are no numeric levels and no
 *    LEVELS table. STATUS names every flag the session has (account, group,
 *    hostmask and exttarget entries together), and the source checks exactly
 *    those letters, so it proves or refutes a privilege;
 *  - `SET #c MLOCK` replaces the whole lock and INFO prints a locked key as
 *    `*`. A change which would have to repeat that key is refused;
 *  - TOPIC is silent when the user is in the channel: only the exact TOPIC
 *    from the verified ChanServ (or its server) is proof. INFO has no topic,
 *    and there is no command to clear one;
 *  - AKICK entries are FLAGS entries holding only `+b`.
 *
 * Founder status is never granted, removed or edited here, not even by a
 * founder. Every write re-reads state, re-checks the reviewed revision and the
 * privilege, sends one command, and needs both the service's own
 * acknowledgement and matching state afterwards.
 */
module ircfiber.irc.services_atheme_channel;

import std.algorithm : all, any, canFind, endsWith, startsWith;
import std.array : split;
import std.ascii : isAlpha, isDigit, isUpper;
import std.conv : to, ConvException;
import std.string : indexOf, lastIndexOf, strip, stripLeft, stripRight;
import std.uni : icmp;

import vibe.data.json : Json;

import ircfiber.irc.services;
import ircfiber.irc.services_grammar : isAthemeVersion, ServicesFamily, servicesFamily;
import ircfiber.irc.services_operation;
import ircfiber.services.config : ServiceId, ServicesProvider;
import ircfiber.services.protocol : ServiceAction, ServiceStatus, groupIdentifier;

// ── Reply text ────────────────────────────────────────────────────────────

private alias Same = bool delegate(string a, string b);

/// `line` is `pattern`, where each `%s` captures one non-empty run.
private bool says(string line, string pattern, out string[] caps) {
    const parts = pattern.split("%s");
    if (!line.startsWith(parts[0])) return false;
    auto rest = line[parts[0].length .. $];
    if (parts.length == 1) return !rest.length;
    foreach (i, part; parts[1 .. $]) {
        ptrdiff_t at;
        if (i + 2 == parts.length) {
            if (!rest.endsWith(part)) return false;
            at = cast(ptrdiff_t) (rest.length - part.length);
        } else at = rest.indexOf(part);
        if (at <= 0) return false;
        caps ~= rest[0 .. at];
        rest = rest[at + part.length .. $];
    }
    return true;
}

private bool says(string line, string pattern) {
    string[] caps;
    return says(line, pattern, caps);
}

private string[] words(string line) {
    return line.split();
}

private bool isNumber(string s) {
    return s.length && s.length <= 9 && s.all!isDigit;
}

/// Leading, trailing and doubled spaces do not survive Atheme's parser.
private bool canonicalSpacing(string text) {
    return !text.length || (text[0] != ' ' && text[$ - 1] != ' ' && !text.canFind("  "));
}

/// Reply lines, read once from first to last.
private struct Cursor {
    const(string)[] lines;
    size_t at;

    bool next(out string line) {
        while (at < lines.length) {
            line = lines[at++].stripRight;
            if (line.length) return true;
        }
        return false;
    }

    bool peek(out string line) {
        const mark = at;
        const found = next(line);
        at = mark;
        return found;
    }

    /// Moves to the first line `opens` accepts; stays put when there is none.
    bool seek(bool delegate(string) opens) {
        foreach (i; at .. lines.length)
            if (opens(lines[i].stripRight)) { at = i; return true; }
        return false;
    }
}

/// Why services refused a command in one general sentence, "" for other text.
/// `Invalid command…` is a module this network did not load.
private string refusalOf(string line, string channel, Same same) {
    string[] caps;
    if (says(line, "Channel %s is not registered.", caps) || says(line, "%s is not registered.", caps))
        return same(caps[0], channel) ? "channel_unregistered" : "target_unregistered";
    if (says(line, "%s is closed.", caps) || says(line, "%s has been closed down by the %s administration.", caps))
        return same(caps[0], channel) ? "channel_closed" : "target_closed";
    if (line == "You are not authorized to perform this operation."
            || line == "You are not authorized to perform this command."
            || line == "You are not authorized to execute this command."
            || says(line, "You do not have the %s privilege.")) return "denied";
    if (line == "You are not logged in.") return "not_identified";
    if (says(line, "Invalid command. Use %s for a command listing.") || says(line, "Invalid %s command.")
            || says(line, "Invalid %s subcommand.")) return "module_unavailable";
    return "";
}

/// 7.3 follows `Invalid … command.` with where to find the list.
private bool isListingHint(string line) {
    return says(line, "Use /msg %s listing.");
}

/// Takes one refusal (and its hint) when the next line is one.
private string takeRefusal(ref Cursor c, string channel, Same same) {
    string line;
    if (!c.peek(line)) return "";
    const why = refusalOf(line, channel, same);
    if (!why.length) return "";
    c.next(line);
    if (why == "module_unavailable" && c.peek(line) && isListingHint(line)) c.next(line);
    return why;
}

// ── Flags ─────────────────────────────────────────────────────────────────

/// A set of flag letters.
private alias Flags = ulong;

private Flags bit(char c) @safe pure nothrow @nogc { return 1UL << (c - 'A'); }

/// `+AFRefiorstv` or bare letters.
private bool parseFlags(string text, out Flags flags) {
    if (text.startsWith("+")) text = text[1 .. $];
    foreach (char c; text) {
        if (!isAlpha(c)) return false;
        flags |= bit(c);
    }
    return true;
}

/// In Atheme's own (ASCII) order.
private string letters(Flags flags) {
    string s;
    foreach (char c; 'A' .. 'z' + 1) if (isAlpha(c) && (flags & bit(c))) s ~= c;
    return s;
}

private struct FlagName { char letter; string name; string description; }

/// `libathemecore/flags.c` names with what `HELP FLAGS` says they allow.
/// F (founder) and b (auto-kick) are not offered: the first is out of reach
/// here, the second is the AKICK list.
private immutable FlagName[] FLAG_NAMES = [
    FlagName('A', "acl-view", "View the access list"),
    FlagName('H', "autohalfop", "Get half-operator status on joining"),
    FlagName('O', "autoop", "Get operator status on joining"),
    FlagName('R', "recover", "Use RECOVER, SYNC and CLEAR"),
    FlagName('S', "successor", "Can inherit the channel"),
    FlagName('V', "autovoice", "Get voice on joining"),
    FlagName('a', "protect", "Use PROTECT and DEPROTECT"),
    FlagName('e', "exempt", "Exempt from auto-kick; can unban themselves"),
    FlagName('f', "acl-change", "Change the access list"),
    FlagName('h', "halfop", "Use HALFOP and DEHALFOP"),
    FlagName('i', "invite", "Use INVITE and GETKEY"),
    FlagName('o', "op", "Use OP and DEOP"),
    FlagName('q', "owner", "Use OWNER and DEOWNER"),
    FlagName('r', "remove", "Use KICK, BAN, UNBAN and QUIET"),
    FlagName('s', "set", "Change channel settings"),
    FlagName('t', "topic", "Change the topic"),
    FlagName('v', "voice", "Use VOICE and DEVOICE"),
];

/// What someone holding `theirs` may add, remove or edit (`allow_flags`;
/// founders may do anything, one's own entry adds one's own flags).
private Flags editable(Flags theirs, bool limitFlags, bool self) {
    if (theirs & bit('F')) return ~0UL;
    enum high = bit('s') | bit('R') | bit('f');
    Flags a = theirs & ~bit('b');
    if (theirs & bit('r')) a |= bit('b');
    if (theirs & bit('o')) a |= bit('O');
    if (theirs & bit('h')) a |= bit('H');
    if (theirs & bit('v')) a |= bit('V');
    if (limitFlags) {
        if (!(theirs & (bit('s') | bit('R')))) a &= bit('b');
        else if ((theirs & high) != high) a &= ~high;
    }
    return self ? a | theirs : a;
}

/// Explicit per-letter change. Two or more letters behind one sign can spell a
/// flag's long name (`+set` is only `+s`), so every letter carries its own.
private string flagsWire(Flags add, Flags remove) {
    string w;
    foreach (char c; letters(add)) { w ~= '+'; w ~= c; }
    foreach (char c; letters(remove)) { w ~= '-'; w ~= c; }
    return w;
}

/// `+AO-v`; a letter named twice counts as last written.
private bool parseChange(string value, out Flags add, out Flags remove) {
    bool signed, adding;
    foreach (char c; value) {
        if (c == '+' || c == '-') { signed = true; adding = c == '+'; continue; }
        if (!signed || !isAlpha(c)) return false;
        if (adding) { add |= bit(c); remove &= ~bit(c); }
        else { remove |= bit(c); add &= ~bit(c); }
    }
    return (add | remove) != 0;
}

// ── Channel state ─────────────────────────────────────────────────────────

private struct AccessRow {
    uint number;
    /// Account, `!group`, exttarget or hostmask.
    string mask;
    Flags flags;
    /// The template these flags equal, as services named it.
    string role;

    bool banOnly() const { return flags == bit('b'); }
}

private struct Akick {
    uint number;
    string mask;
    string reason;
}

private struct Role {
    string name;
    Flags flags;
}

private struct Lock {
    bool adding;
    char mode;
    /// Empty for a locked key: INFO never shows it.
    string param;
}

private struct Setting {
    string option;
    string nativeName;
}

private immutable Setting[] SETTINGS = [
    Setting("restricted", "RESTRICTED"),
    // Both providers enforce access-list authority for elevated channel prefixes.
    Setting("secureOps", "SECURE"),
    Setting("privateChannel", "PRIVATE"),
    Setting("guard", "GUARD"),
    Setting("pubAcl", "PUBACL"),
    Setting("verbose", "VERBOSE"),
    Setting("antiflood", "ANTIFLOOD"),
];

private struct FloodMode { string wire, value; }
private immutable FloodMode[] FLOOD_MODES = [
    FloodMode("QUIET", "quiet"), FloodMode("KICKBAN", "kickBan"), FloodMode("AKILL", "aKill"),
];

private enum Offered { unknown, no, yes }

private struct ChannelHelp {
    bool asked;
    bool commandsRead;
    bool settingsRead;
    string[] commands;
    string[] settings;

    Offered command(string name) const {
        if (!commandsRead) return Offered.unknown;
        return commands.canFind(name) ? Offered.yes : Offered.no;
    }

    Offered setting(string name) const {
        if (!settingsRead) return Offered.unknown;
        return settings.canFind(name) ? Offered.yes : Offered.no;
    }
}

private enum Part : uint {
    info = 1,
    status = 2,
    flags = 4,
    akick = 8,
    /// Which commands this network's ChanServ has; asked once per connection.
    commands = 16,
    roles = 32,
    /// Reprove the loaded command tree for options and SYNC.
    currentCommands = 64,
}

private struct Channel {
    string name;
    // INFO
    bool infoRead;
    bool registered;
    string canonicalName;
    string founder;
    bool keepTopic;
    bool topicLock;
    bool limitFlags;
    string lockText;
    bool lockCut;
    bool optionsRead;
    bool[SETTINGS.length] options;
    bool verboseOps;
    bool floodModeSeen;
    bool floodModeAbsentKnown;
    string floodMode;
    ChannelHelp help;
    // STATUS
    bool statusRead;
    string statusRefusal;
    Flags mine;
    // FLAGS
    bool listRead;
    string listRefusal;
    AccessRow[] rows;
    // AKICK LIST
    bool akicksRead;
    string akickRefusal;
    Akick[] akicks;
    // TEMPLATE #c
    Role[] roles;
    /// INFO's own refusal: closed, denied, module_unavailable.
    string refusal;
    /// A reply that is not Atheme's grammar.
    bool unrecognised;
}

/// `Founder    : a, b` → value; the label is padded to ten columns.
private bool field(string line, string label, out string value) {
    if (!line.startsWith(label)) return false;
    const rest = line[label.length .. $].stripLeft;
    if (!rest.startsWith(":")) return false;
    value = rest[1 .. $].strip;
    return true;
}

/// Stock INFO omits Flags when empty, not when PRIVATE hides the founder or
/// other details. Only infer OFF from that omission in recognisable English INFO.
private bool isOtherInfoRow(string line) {
    foreach (label; ["Successor", "Last used", "URL", "Email", "Entrymsg", "Metadata", "Prefix"]) {
        string value;
        if (field(line, label, value)) return true;
    }
    return says(line, "%s custom metadata entry not shown.")
        || says(line, "%s custom metadata entries not shown.")
        || says(line, "Use /msg %s TAXONOMY %s to view it.")
        || says(line, "Use /msg %s TAXONOMY %s to view them.")
        || says(line, "%s was MARKED by %s on %s (%s).")
        || says(line, "%s was CLOSED by %s on %s (%s).")
        || says(line, "%s is temporarily holding this channel.");
}

private bool parseInfo(ref Cursor c, Same same, ref Channel s) {
    const why = takeRefusal(c, s.name, same);
    if (why.length) {
        if (why == "channel_unregistered") s.infoRead = true;
        else s.refusal = why;
        return true;
    }
    string line;
    string[] caps;
    if (!c.next(line) || !says(line, "Information on %s:", caps) || !same(caps[0], s.name)) return false;
    s.canonicalName = caps[0];
    bool flagsSeen, flagsValid, registeredRow, unknownRow, founderSeen;
    while (c.next(line)) {
        string v;
        if (line == "*** End of Info ***") {
            s.infoRead = s.registered = true;
            s.optionsRead = flagsSeen ? flagsValid : registeredRow && !unknownRow;
            s.floodModeAbsentKnown = registeredRow && !unknownRow;
            return true;
        }
        if (field(line, "Founder", v)) {
            if (founderSeen) return false;
            founderSeen = true;
            s.founder = v;
        } else if (field(line, "Mode lock", v)) { if (!s.lockText.length) s.lockText = v; }
        else if (line.startsWith("Mode lock is too long")) s.lockCut = true;
        else if (field(line, "Registered", v)) registeredRow = v.length != 0;
        else if (field(line, "AntiFlood", v)) {
            s.floodMode = "";
            if (!s.floodModeSeen) {
                if (v == "(default)") s.floodMode = "on";
                else foreach (mode; FLOOD_MODES) if (mode.wire == v) { s.floodMode = mode.value; break; }
            }
            s.floodModeSeen = true;
        } else if (field(line, "Flags", v)) {
            if (flagsSeen) { flagsValid = false; continue; }
            flagsSeen = true;
            flagsValid = v.length != 0;
            foreach (w; words(v)) {
                if (w == "KEEPTOPIC") s.keepTopic = true;
                else if (w == "TOPICLOCK") s.topicLock = true;
                else if (w == "LIMITFLAGS") s.limitFlags = true;
                else if (w == "VERBOSE_OPS") s.verboseOps = true;
                else if (w != "HOLD" && w != "FANTASY" && w != "NOSYNC") {
                    bool known;
                    foreach (i, setting; SETTINGS)
                        if (w == setting.nativeName) { s.options[i] = known = true; break; }
                    if (!known) flagsValid = false;
                }
            }
        } else if (!isOtherInfoRow(line)) unknownRow = true;
    }
    return false;
}

private bool parseStatus(ref Cursor c, Same same, ref Channel s) {
    s.statusRefusal = takeRefusal(c, s.name, same);
    if (s.statusRefusal.length) return true;
    string line;
    string[] caps;
    if (!c.next(line)) return false;
    if (says(line, "You have access flags %s on %s.", caps)) {
        if (!same(caps[1], s.name) || !caps[0].startsWith("+")
                || !parseFlags(caps[0], s.mine) || !s.mine) return false;
    } else if (says(line, "You are banned from %s.", caps)) {
        if (!same(caps[0], s.name)) return false;
        s.mine = bit('b');
    } else if (!says(line, "You have no special access to %s.", caps) || !same(caps[0], s.name)) return false;
    s.statusRead = true;
    return true;
}

private bool isRule(string line) {
    return line.length > 4 && line.all!(ch => ch == '-' || ch == ' ');
}

/// 7.2: `1     alice   +AFR…   (VOP) (#c) [modified …]`; 7.3 has no `(#c)`.
private bool parseAccessRow(string line, string channel, Same same, out AccessRow row) {
    const w = words(line);
    if (w.length < 3 || !isNumber(w[0]) || !w[2].startsWith("+") || !parseFlags(w[2], row.flags)) return false;
    row.number = w[0].to!uint;
    row.mask = w[1];
    if (w.length > 3 && w[3].length > 2 && w[3][0] == '(' && w[3][$ - 1] == ')'
            && !same(w[3][1 .. $ - 1], channel)) row.role = w[3][1 .. $ - 1];
    return true;
}

private bool parseAccess(ref Cursor c, Same same, ref Channel s) {
    s.listRefusal = takeRefusal(c, s.name, same);
    if (s.listRefusal.length) return true;
    string line;
    if (!c.next(line) || !line.startsWith("Entry") || !line.endsWith("Flags")) return false;
    if (!c.next(line) || !isRule(line)) return false;
    AccessRow[] rows;
    while (c.next(line)) {
        if (isRule(line)) {
            string[] caps;
            if (!c.next(line) || !says(line, "End of %s FLAGS listing.", caps) || !same(caps[0], s.name)) return false;
            s.rows = rows;
            s.listRead = true;
            return true;
        }
        AccessRow row;
        if (!parseAccessRow(line, s.name, same, row)) return false;
        rows ~= row;
    }
    return false;
}

/// `3: *!*@host (reason) [setter: x, modified: 2 days ago]`. A long reason can
/// push the end off the IRC line; the mask always survives.
private bool parseAkickRow(string line, out Akick row) {
    const colon = line.indexOf(": ");
    if (colon <= 0 || !isNumber(line[0 .. colon])) return false;
    auto rest = line[colon + 2 .. $];
    const open = rest.indexOf(" (");
    if (open <= 0 || rest[0 .. open].canFind(' ')) return false;
    row.number = line[0 .. colon].to!uint;
    row.mask = rest[0 .. open];
    rest = rest[open + 2 .. $];
    const close = rest.lastIndexOf(") [");
    row.reason = close >= 0 ? rest[0 .. close] : rest;
    if (row.reason == "no AKICK reason specified") row.reason = "";
    return true;
}

private bool parseAkicks(ref Cursor c, Same same, ref Channel s) {
    s.akickRefusal = takeRefusal(c, s.name, same);
    if (s.akickRefusal.length) return true;
    string line;
    string[] caps;
    if (!c.next(line) || !says(line, "AKICK list for %s:", caps) || !same(caps[0], s.name)) return false;
    Akick[] rows;
    while (c.next(line)) {
        if (says(line, "Total of %s in %s's AKICK list.", caps)) {
            const count = words(caps[0]);
            if (!same(caps[1], s.name) || !count.length || !isNumber(count[0]) || count[0].to!size_t != rows.length)
                return false;
            s.akicks = rows;
            s.akicksRead = true;
            return true;
        }
        Akick row;
        if (!parseAkickRow(line, row)) return false;
        rows ~= row;
    }
    return false;
}

private bool isRoleHeader(string line) {
    const w = words(line);
    return w.length == 2 && w[0] == "Name" && w[1] == "Flags";
}

/// One TEMPLATE table. `channelOwn` tells the channel's from the network's.
private bool parseRoles(ref Cursor c, string channel, Same same, out Role[] roles, out bool channelOwn) {
    string line;
    string[] caps;
    if (!c.next(line) || !isRoleHeader(line) || !c.next(line) || !isRule(line)) return false;
    while (c.next(line)) {
        if (isRule(line)) {
            if (!c.next(line)) return false;
            if (says(line, "End of %s TEMPLATE listing.", caps)) {
                channelOwn = true;
                return same(caps[0], channel);
            }
            return line == "End of network wide template list.";
        }
        const w = words(line);
        Role r;
        if (w.length < 2 || !w[1].startsWith("+") || !parseFlags(w[1], r.flags)) return false;
        r.name = w[0];
        roles ~= r;
    }
    return false;
}

/// Command names in the pinned HELP COMMANDS or HELP SET listing.
private bool parseHelpListing(ref Cursor c, string nick, Same same, bool subcommands, out string[] names) {
    string line;
    string[] caps;
    if (!c.next(line) || !says(line, "***** %s Help *****", caps) || !same(caps[0], nick)) return false;
    const heading = subcommands ? "The following subcommands are available:" : "The following commands are available:";
    bool listed;
    while (c.next(line)) {
        if (line == "***** End of Help *****") return listed && names.length != 0;
        if (line.startsWith("***** ")) return false;
        if (line == heading) { listed = true; continue; }
        if (!listed) continue;
        const w = words(line);
        if (w.length > 1 && w[0].length > 1 && w[0].all!(ch => isUpper(ch) || isDigit(ch) || ch == '_')) names ~= w[0];
    }
    return false;
}

// ── What this network offers ──────────────────────────────────────────────

private enum FACT_COMMANDS = "atheme.chanserv.commands";
private enum FACT_ROLES = "atheme.chanserv.templates";

/// Element 0 of a fact is a marker, so "asked, nothing found" is not null.
private Offered offeredIn(const string[] fact, string command) {
    if (fact.length < 2) return Offered.unknown;
    return fact[1 .. $].canFind(command) ? Offered.yes : Offered.no;
}

private ChannelHelp readChannelHelp(ref Cursor c, string nick, Same same) {
    ChannelHelp help;
    help.asked = true;
    help.commandsRead = parseHelpListing(c, nick, same, false, help.commands);
    if (help.commandsRead)
        help.settingsRead = !help.commands.canFind("SET") || parseHelpListing(c, nick, same, true, help.settings);
    return help;
}

private string[] commandsFact(const ref ChannelHelp help) {
    string[] fact = [""];
    if (help.commandsRead) fact ~= help.commands;
    if (help.settingsRead) foreach (name; help.settings) fact ~= "SET " ~ name;
    return fact;
}

private Role[] rolesOf(const string[] fact) {
    Role[] roles;
    foreach (row; fact.length ? fact[1 .. $] : null) {
        const w = words(row);
        Role r;
        if (w.length == 2 && parseFlags(w[1], r.flags)) { r.name = w[0]; roles ~= r; }
    }
    return roles;
}

// ── One request ───────────────────────────────────────────────────────────

private final class Job {
    ServicesTransaction txn;
    string channel;
    /// Authority the whole request was judged under.
    ulong generation;
    Same same;

    this(ServicesTransaction txn, string channel) {
        this.txn = txn;
        this.channel = channel;
        generation = txn.capabilityGeneration();
        same = (string a, string b) => txn.sameNick(a, b);
    }

    Offered offered(string command) { return offeredIn(txn.serviceFact(FACT_COMMANDS), command); }

    bool identified() { return txn.actor.state == ServicesActorState.account; }

    /// Reads `parts` in one frame over a copy of `base`. Answers the request
    /// itself, and does not call back, when the reply cannot be used.
    void read(Channel base, uint parts, void delegate(Channel) done) {
        read(base, parts, (Channel s, ServiceFrame f) {
            if (!frameComplete(f)) { incomplete(f, null); return; }
            if (s.unrecognised) { txn.complete(ServiceStatus.unconfirmed, "unrecognised_reply"); return; }
            if (s.refusal.length) {
                txn.complete(s.refusal == "module_unavailable" ? ServiceStatus.unavailable : ServiceStatus.rejected,
                    s.refusal);
                return;
            }
            done(s);
        });
    }

    /// ditto, handing back whatever was read.
    void read(Channel base, uint parts, void delegate(Channel, ServiceFrame) done) {
        auto s = base;
        s.name = channel;
        ServiceFrameSpec spec;
        if (parts & Part.info) {
            s.infoRead = s.registered = s.keepTopic = s.topicLock = s.limitFlags = s.lockCut = s.optionsRead = false;
            s.options[] = false;
            s.verboseOps = s.floodModeSeen = s.floodModeAbsentKnown = false;
            s.canonicalName = s.founder = s.lockText = s.refusal = s.floodMode = "";
            spec.bodies ~= "INFO " ~ channel;
        }
        if (parts & Part.status) {
            s.statusRead = false;
            s.statusRefusal = "";
            s.mine = 0;
            spec.bodies ~= "STATUS " ~ channel;
        }
        if (parts & Part.flags) {
            s.listRead = false;
            s.rows = null;
            spec.bodies ~= "FLAGS " ~ channel;
        }
        if (parts & Part.akick) {
            s.akicksRead = false;
            s.akicks = null;
            spec.bodies ~= "AKICK " ~ channel ~ " LIST";
        }
        // The rest only adds to the view; it never fails the read.
        const askCommands = (parts & Part.currentCommands) != 0
            || ((parts & Part.commands) && txn.serviceFact(FACT_COMMANDS) is null);
        const askRoles = (parts & Part.roles) && txn.serviceFact(FACT_ROLES) is null;
        if (askCommands) spec.bodies ~= ["HELP COMMANDS", "HELP SET"];
        if (askRoles) spec.bodies ~= "TEMPLATE";
        if (parts & Part.roles) spec.bodies ~= "TEMPLATE " ~ channel;
        txn.frame(spec, (ServiceFrame f) {
            if (frameComplete(f)) {
                auto c = Cursor(servicePlainLines(f));
                const core = parseParts(c, parts, same, s);
                s.unrecognised = !core;
                if (core) readExtras(c, askCommands, askRoles, (parts & Part.roles) != 0, s);
            }
            done(s, f);
        });
    }

    private void readExtras(ref Cursor c, bool askCommands, bool askRoles, bool wantRoles, ref Channel s) {
        if (askCommands) {
            s.help = readChannelHelp(c, txn.endpoint.nick, same);
            // Preserve the legacy cache's all-or-unknown contract.
            txn.rememberServiceFact(FACT_COMMANDS,
                s.help.commandsRead && s.help.settingsRead ? commandsFact(s.help) : [""]);
        }
        if (!wantRoles) return;
        Role[] own;
        while (c.seek((l) => isRoleHeader(l))) {
            Role[] roles;
            bool channelOwn;
            if (!parseRoles(c, channel, same, roles, channelOwn)) break;
            if (channelOwn) { own = roles; continue; }
            if (!askRoles) continue;
            string[] fact = [""];
            foreach (r; roles) fact ~= r.name ~ " +" ~ letters(r.flags);
            txn.rememberServiceFact(FACT_ROLES, fact);
        }
        // The channel's own template wins over the network's of that name.
        foreach (r; rolesOf(txn.serviceFact(FACT_ROLES)))
            if (!own.any!(o => icmp(o.name, r.name) == 0)) own ~= r;
        s.roles = own;
    }

    /// Sends the one changing command.
    void write(string body, ServiceFrameKind kind, ServiceFrameDone done, ServiceFrameTerminal terminal = null) {
        if (!txn.fits(body)) { txn.complete(ServiceStatus.rejected, "line_too_long"); return; }
        ServiceFrameSpec spec;
        spec.bodies = [body];
        spec.kind = kind;
        spec.terminal = terminal;
        spec.mutating = true;
        spec.preflight = () => txn.live() && txn.capabilityGeneration() == generation;
        txn.frame(spec, done);
    }

    /// A frame that did not close between its fences.
    void incomplete(const ref ServiceFrame f, string[] details) {
        const never = f.outcome == ServiceFrameOutcome.unavailable && !txn.dispatched;
        txn.complete(never ? ServiceStatus.unavailable : ServiceStatus.unconfirmed,
            f.reason.length ? f.reason : "frame_incomplete", Json.undefined, "", Json.undefined, details);
    }

    void reject(string reason) { txn.complete(ServiceStatus.rejected, reason); }

    /// False (and answered) unless `cap` lets the request go out.
    bool permitted(Cap cap) {
        if (cap.requestable) return true;
        txn.complete(cap.state == "denied" ? ServiceStatus.rejected : ServiceStatus.unavailable, cap.reason);
        return false;
    }

    /// Outcome of a write from its acknowledgement and the state read after it.
    void finish(Ack ack, bool expected, Json view, string revision, Json caps, string[] details) {
        final switch (ack.state) {
            case AckState.accepted:
                txn.complete(expected ? ServiceStatus.confirmed : ServiceStatus.unconfirmed,
                    expected ? "" : "readback_mismatch", view, revision, caps, details);
                return;
            case AckState.rejected:
                txn.complete(ServiceStatus.rejected, ack.reason, view, revision, caps, details);
                return;
            case AckState.none:
                // State without an acknowledgement is not this request's success.
                txn.complete(ServiceStatus.unconfirmed, expected ? "observed_without_ack" : "no_recognized_reply",
                    view, revision, caps, details);
                return;
        }
    }

    /// The write was answered but the state could not be read again.
    void unread(Ack ack, string[] details) {
        const refused = ack.state == AckState.rejected;
        txn.complete(refused ? ServiceStatus.rejected : ServiceStatus.unconfirmed,
            refused ? ack.reason : ack.state == AckState.accepted ? "readback_unavailable" : "no_recognized_reply",
            Json.undefined, "", Json.undefined, details);
    }
}

/// The state bodies, strictly in the order they were asked.
private bool parseParts(ref Cursor c, uint parts, Same same, ref Channel s) {
    return (!(parts & Part.info) || parseInfo(c, same, s))
        && (!(parts & Part.status) || parseStatus(c, same, s))
        && (!(parts & Part.flags) || parseAccess(c, same, s))
        && (!(parts & Part.akick) || parseAkicks(c, same, s));
}

// ── Acknowledgements ──────────────────────────────────────────────────────

private enum AckState { none, accepted, rejected }

private struct Ack {
    AckState state;
    string reason;
    string[] caps;
}

/// One sentence. `reason` empty = success.
private struct Rule {
    string pattern;
    string reason;
}

private Ack classify(const string[] lines, const Rule[] rules, string channel, Same same) {
    Ack ack;
    foreach (raw; lines) {
        const line = raw.strip;
        if (!line.length) continue;
        string why;
        string[] caps;
        bool known;
        foreach (r; rules)
            if (says(line, r.pattern, caps)) { known = true; why = r.reason; break; }
        if (!known) {
            why = refusalOf(line, channel, same);
            if (!why.length) continue;
        }
        // Any refusal outranks a success line: nothing here half-succeeds.
        if (why.length) return Ack(AckState.rejected, why, caps);
        if (ack.state == AckState.none) ack = Ack(AckState.accepted, "", caps);
    }
    return ack;
}

/// A success for another channel is not evidence for this command.
private Ack channelAck(const string[] lines, const Rule[] rules, string channel, Same same) {
    auto ack = classify(lines, rules, channel, same);
    if (ack.state == AckState.accepted && !same(ack.caps[0], channel)) return Ack.init;
    return ack;
}

// ── Capabilities ──────────────────────────────────────────────────────────

private struct Cap {
    string state;
    string reason;

    bool requestable() const { return state == "allowed" || state == "service_checked"; }
    Json json() const { return serviceCapability(state, reason); }
}

private void putCap(ref Json caps, ServiceAction action, Cap c) {
    putServiceCapability(caps, action, c.state, c.reason);
}

/// `command` needs every flag in `needed`.
private Cap flagCap(bool identified, Offered offered, const ref Channel s, Flags needed) {
    if (!identified) return Cap("denied", "not_identified");
    if (!s.registered) return Cap("unsupported", "channel_unregistered");
    if (offered == Offered.no) return Cap("unsupported", "module_unavailable");
    if (!s.statusRead) return Cap("service_checked", "service_authorization_required");
    if ((s.mine & needed) != needed) return Cap("denied", "denied");
    return offered == Offered.yes ? Cap("allowed") : Cap("service_checked", "service_authorization_required");
}

/// Channel controls require positive HELP and live STATUS, not service_checked.
private Cap verifiedFlagCap(bool identified, Offered offered, const ref Channel s, Flags needed) {
    const cap = flagCap(identified, offered, s, needed);
    if (cap.state != "service_checked") return cap;
    return offered == Offered.unknown ? Cap("unknown", "help_unavailable")
        : Cap("unknown", "authority_unverified");
}

private Cap recoveryCap(Job job, const ref Channel s, string command) {
    return verifiedFlagCap(job.identified, s.help.command(command), s, bit('R'));
}

private Cap banSearchCap(Offered offered) {
    final switch (offered) {
        case Offered.yes: return Cap("allowed");
        case Offered.no: return Cap("unsupported", "module_unavailable");
        case Offered.unknown: return Cap("unknown", "help_unavailable");
    }
}

private enum CLONE_UNSUPPORTED = "clone_scope_unsupported";

/// Changing the access list at all; `accessRefusal` judges the particular change.
private Cap accessCap(bool identified, const ref Channel s) {
    if (!identified) return Cap("denied", "not_identified");
    if (!s.registered) return Cap("unsupported", "channel_unregistered");
    if (!s.listRead) return s.listRefusal == "module_unavailable"
        ? Cap("unsupported", "module_unavailable") : Cap("unknown", "access_list_incomplete");
    if (!s.statusRead) return Cap("service_checked", "service_authorization_required");
    return s.mine & (bit('F') | bit('f')) ? Cap("allowed") : Cap("denied", "denied");
}

/// Why `before` may not become `before + add - remove`, "" when it may.
private string accessRefusal(const ref Channel s, bool self, Flags before, Flags add, Flags remove) {
    if ((before | add | remove) & bit('F')) return "founder_protected";
    if ((before | add | remove) & bit('b')) return "target_on_akick";
    if (((before | add) & ~remove) == before) return "unchanged";
    if (!s.statusRead) return "";
    return (before | add | remove) & ~editable(s.mine, s.limitFlags, self) ? "flags_not_permitted" : "";
}

// ── Views ─────────────────────────────────────────────────────────────────

private Json channelView(const ref Channel s) {
    auto j = Json.emptyObject;
    j["kind"] = Json("channel");
    j["provider"] = Json("atheme");
    j["channel"] = Json(s.name);
    j["registered"] = Json(s.registered);
    if (s.registered) {
        if (s.founder.length) j["founder"] = Json(s.founder);
        j["keepTopic"] = Json(s.keepTopic);
        j["topicLocked"] = Json(s.topicLock);
    }
    return j;
}

/// STATUS is Atheme's effective user ACL, not a guess from direct FLAGS rows or
/// WHY explanations (which can name host masks and private ban reasons).
private bool hasAclView(const ref Channel s) {
    return s.statusRead && (s.mine & bit('A')) != 0;
}

private bool hasInfoFlag(const ref Channel s, string name) {
    if (!s.optionsRead) return false;
    foreach (i, setting; SETTINGS) if (setting.nativeName == name) return s.options[i];
    return false;
}

private bool memoChannelBasis(const ref Channel s, out Json basis) {
    const pubAcl = hasInfoFlag(s, "PUBACL");
    const aclView = hasAclView(s);
    if (!s.registered || !s.statusRead || !s.canonicalName.length || !s.founder.length || (!pubAcl && !aclView))
        return false;
    basis = channelView(s);
    basis["channel"] = Json(s.canonicalName);
    basis["actorAclView"] = Json(aclView);
    if (s.optionsRead) basis["pubAcl"] = Json(pubAcl);
    return true;
}

/// Read SENDOPS authority from a separately pinned ChanServ, never using the
/// native operator override. The basis excludes INFO timestamps and ACL rows.
package void readAthemeMemoChannel(ServicesTransaction txn, string channel, void delegate(bool eligible, Json basis) done) {
    if (!channel.startsWith("#")) { txn.complete(ServiceStatus.unavailable, "channel_type_unsupported"); return; }
    txn.resolveService(ServiceId.chanServ, (bool ok, string reason, ServicesEndpoint ep) {
        if (!ok) { txn.complete(ServiceStatus.unavailable, reason); return; }
        if (!isAthemeVersion(ep.version_)) { txn.complete(ServiceStatus.unavailable, "adapter_unavailable"); return; }
        const generation = txn.capabilityGeneration();
        ServiceFrameSpec spec;
        spec.bodies = ["INFO " ~ channel, "STATUS " ~ channel];
        txn.frameOn(ServiceId.chanServ, spec, (ServiceFrame f) {
            if (!frameComplete(f)) {
                txn.complete(f.outcome == ServiceFrameOutcome.unavailable ? ServiceStatus.unavailable : ServiceStatus.unconfirmed,
                    f.reason.length ? f.reason : "frame_incomplete");
                return;
            }
            Channel s;
            s.name = channel;
            auto c = Cursor(servicePlainLines(f));
            Same same = (a, b) => txn.sameNick(a, b);
            string extra;
            if (f.target != ep.target || generation != txn.capabilityGeneration()
                    || !parseParts(c, Part.info | Part.status, same, s) || c.next(extra)) {
                txn.complete(ServiceStatus.unconfirmed, "unrecognised_reply");
                return;
            }
            if (s.refusal == "module_unavailable" || s.statusRefusal == "module_unavailable") {
                txn.complete(ServiceStatus.unavailable, "module_unavailable");
                return;
            }
            if (s.refusal == "channel_closed" || s.refusal == "denied") {
                done(false, Json.undefined);
                return;
            }
            if ((!s.registered && s.infoRead && s.statusRefusal == "channel_unregistered")
                    || (s.registered && s.statusRead && !hasAclView(s) && s.optionsRead && !hasInfoFlag(s, "PUBACL"))) {
                done(false, Json.undefined);
                return;
            }
            Json basis;
            if (!memoChannelBasis(s, basis)) {
                txn.complete(ServiceStatus.unconfirmed, "unrecognised_reply");
                return;
            }
            basis["channelRevision"] = Json(servicesRevisionFor(ep, txn.actor, txn.epoch, basis));
            done(true, basis);
        });
    });
}

private bool isAccountName(string mask) {
    return mask.length && !"#&+!$=".canFind(mask[0]) && !mask.any!(ch => "!@*?:".canFind(ch));
}

/// Rows holding only `+b` are left out: those are the AKICK list.
private Json accessEntries(const ref Channel s, bool full) {
    auto entries = Json.emptyArray;
    foreach (r; s.rows) {
        if (r.banOnly) continue;
        auto j = Json.emptyObject;
        j[isAccountName(r.mask) ? "account" : "mask"] = Json(r.mask);
        j["provider"] = Json("flags");
        j["value"] = Json("+" ~ letters(r.flags));
        if (full) {
            j["id"] = Json(r.number.to!string);
            if (r.role.length) j["role"] = Json(r.role);
        }
        entries ~= j;
    }
    return entries;
}

private Json accessBase(const ref Channel s, bool full) {
    auto j = Json.emptyObject;
    j["kind"] = Json("channelAccess");
    j["provider"] = Json("atheme");
    j["channel"] = Json(s.name);
    j["registered"] = Json(s.registered);
    if (s.founder.length) j["founder"] = Json(s.founder);
    j["entries"] = accessEntries(s, full);
    j["complete"] = Json(s.listRead || !s.registered);
    return j;
}

/// Letters a person can be given here. Half-operator, protect and owner exist
/// only where the server has them, successor only with its module (`every`
/// includes it unseen); any letter in use on the network counts.
private Flags grantable(const ref Channel s, string prefixModes, bool every = false) {
    Flags seen = s.mine, known;
    foreach (r; s.rows) seen |= r.flags;
    foreach (r; s.roles) seen |= r.flags;
    foreach (n; FLAG_NAMES) {
        if (n.letter == 'S' && !every) continue;
        const mode = n.letter == 'H' ? 'h' : n.letter;
        if ((mode == 'h' || mode == 'a' || mode == 'q') && !prefixModes.canFind(mode)) continue;
        known |= bit(n.letter);
    }
    return (known | seen) & ~(bit('F') | bit('b'));
}

private string prefixModes(ServicesTransaction txn) {
    const p = txn.isupport("PREFIX");
    const close = p.indexOf(')');
    return p.length && p[0] == '(' && close > 0 ? p[1 .. close] : "";
}

private Json accessView(Job job, const ref Channel s) {
    auto j = accessBase(s, true);
    const cap = accessCap(job.identified, s);
    j["providers"] = s.registered && s.listRefusal != "module_unavailable" ? Json([Json("flags")]) : Json.emptyArray;
    j["xopTiers"] = Json.emptyArray;
    j["levels"] = Json.emptyArray;
    auto pc = Json.emptyObject;
    pc["xop"] = Cap("unsupported", "provider_unavailable").json;
    pc["access"] = Cap("unsupported", "provider_unavailable").json;
    pc["flags"] = cap.json;
    j["providerCapabilities"] = pc;

    auto privileges = Json.emptyArray;
    auto definitions = Json.emptyArray;
    const offered = grantable(s, prefixModes(job.txn));
    foreach (char c; letters(offered)) {
        auto d = Json.emptyObject;
        string name = [c].idup, description;
        foreach (n; FLAG_NAMES) if (n.letter == c) { name = n.name; description = n.description; }
        d["flag"] = Json([c].idup);
        d["description"] = Json(description.length ? description : "Set by this network");
        definitions ~= d;
        if (s.mine & bit(c)) privileges ~= Json(name);
    }
    j["actorPrivileges"] = privileges;
    j["flagDefinitions"] = definitions;
    if (s.mine & bit('F')) j["actorIsFounder"] = Json(true);

    const mayGive = editable(s.mine, s.limitFlags, false);
    auto roles = Json.emptyArray;
    foreach (r; s.roles) {
        if (!r.flags || r.flags & (bit('F') | bit('b'))) continue;
        auto o = Json.emptyObject;
        o["name"] = Json(r.name);
        o["flags"] = Json("+" ~ letters(r.flags));
        o["grantable"] = Json(cap.requestable && (!s.statusRead || !(r.flags & ~mayGive)));
        roles ~= o;
    }
    j["roles"] = roles;
    return j;
}

private string accessRevision(Job job, const ref Channel s) {
    auto basis = accessBase(s, false);
    basis["limitFlags"] = Json(s.limitFlags);
    return servicesRevision(job.txn, basis);
}

private Json infoCaps(Job job, const ref Channel s) {
    auto caps = Json.emptyObject;
    putCap(caps, ServiceAction.channelInfo, Cap("allowed"));
    putCap(caps, ServiceAction.channelRegister, registerCap(job, s));
    putCap(caps, ServiceAction.channelTopicSet, flagCap(job.identified, job.offered("TOPIC"), s, bit('t')));
    putCap(caps, ServiceAction.channelTopicLock, flagCap(job.identified, job.offered("SET TOPICLOCK"), s, bit('s')));
    putCap(caps, ServiceAction.channelKeepTopic, flagCap(job.identified, job.offered("SET KEEPTOPIC"), s, bit('s')));
    if (s.help.asked) {
        putCap(caps, ServiceAction.channelSync, recoveryCap(job, s, "SYNC"));
        auto recover = recoveryCap(job, s, "RECOVER").json;
        recover["effects"] = Json([Json("stripOtherPrefixes"), Json("changeLiveModes"),
            Json("removeMatchingBans"), Json("addBanException"), Json("inviteActor")]);
        caps["channelRecover"] = recover;
        putCap(caps, ServiceAction.channelBanSearch, banSearchCap(s.help.command("BANSEARCH")));
    }
    const clone = Cap("unsupported", CLONE_UNSUPPORTED);
    putCap(caps, ServiceAction.channelClonePreview, clone);
    putCap(caps, ServiceAction.channelClone, clone);
    return caps;
}

/// register.c: in the channel with operator, protect or owner status.
private Cap registerCap(Job job, const ref Channel s) {
    if (!job.identified) return Cap("denied", "not_identified");
    if (s.registered) return Cap("unsupported", "already_registered");
    if (job.offered("REGISTER") == Offered.no) return Cap("unsupported", "module_unavailable");
    string mine;
    if (!job.txn.ownChannelStatus(s.name, mine)) return Cap("denied", "not_in_channel");
    const p = job.txn.isupport("PREFIX");
    const modes = prefixModes(job.txn);
    if (!modes.length) return mine.canFind('@') ? Cap("allowed") : Cap("denied", "not_channel_operator");
    const symbols = p[modes.length + 2 .. $];
    foreach (i, char m; modes)
        if ((m == 'o' || m == 'a' || m == 'q') && i < symbols.length && mine.canFind(symbols[i])) return Cap("allowed");
    return Cap("denied", "not_channel_operator");
}

private Json accessCaps(Job job, const ref Channel s) {
    auto caps = Json.emptyObject;
    putCap(caps, ServiceAction.channelAccessList, !s.registered || s.listRead ? Cap("allowed")
        : Cap(s.listRefusal == "module_unavailable" ? "unsupported" : "denied", s.listRefusal));
    const cap = accessCap(job.identified, s);
    putCap(caps, ServiceAction.channelAccessSet, cap);
    // Anyone may give up their own entry.
    const own = s.listRead && s.rows.any!(r => job.same(r.mask, job.txn.actor.account)
        && !(r.flags & (bit('F') | bit('b'))));
    putCap(caps, ServiceAction.channelAccessRemove, job.identified && own ? Cap("allowed") : cap);
    return caps;
}

// ── Operations ────────────────────────────────────────────────────────────

private abstract class AthemeOperation : ServicesOperation {
    bool supports(const ref ServicesEndpoint endpoint) {
        return servicesFamily(endpoint.version_) == ServicesFamily.atheme;
    }

    void run(ServicesTransaction txn) {
        const channel = serviceParam(txn, "channel");
        // Every Atheme command tests for '#' itself.
        if (!channel.startsWith("#")) { txn.complete(ServiceStatus.rejected, "channel_type_unsupported"); return; }
        if (!txn.fits("AKICK " ~ channel ~ " LIST")) { txn.complete(ServiceStatus.rejected, "line_too_long"); return; }
        start(new Job(txn, channel));
    }

    abstract void start(Job job);
}

private enum CHANNEL_CONTROL_READ = Part.info | Part.status | Part.currentCommands;

private final class InfoOperation : AthemeOperation {
    override void start(Job job) {
        job.read(Channel.init, CHANNEL_CONTROL_READ, (Channel s) {
            auto view = channelView(s);
            job.txn.complete(ServiceStatus.confirmed, "", view, servicesRevision(job.txn, view), infoCaps(job, s));
        });
    }
}

// ── Channel options, sync and clone ──────────────────────────────────────

/// Empty means the native state cannot be proved. In particular, an enabled
/// flood policy's absent metadata means default only if INFO could show it.
private string optionValue(const ref Channel s, size_t index) {
    if (!s.optionsRead) return "";
    const enabled = s.options[index];
    const name = SETTINGS[index].nativeName;
    if (name == "VERBOSE" && s.verboseOps) return enabled ? "" : "ops";
    if (name == "ANTIFLOOD") {
        if (s.floodModeSeen) return enabled ? s.floodMode : "";
        if (enabled && (!s.floodModeAbsentKnown || (hasInfoFlag(s, "PRIVATE") && !hasAclView(s))))
            return "";
    }
    return enabled ? "on" : "off";
}

private string optionWire(string name, string value) {
    if (value == "on") return "ON";
    if (value == "off") return "OFF";
    if (name == "VERBOSE" && value == "ops") return "OPS";
    if (name == "ANTIFLOOD")
        foreach (mode; FLOOD_MODES) if (mode.value == value) return mode.wire;
    return "";
}

private Json optionsView(const ref Channel s) {
    auto options = Json.emptyObject;
    foreach (i, setting; SETTINGS) {
        if (s.help.setting(setting.nativeName) != Offered.yes) continue;
        const value = optionValue(s, i);
        if (value.length) options[setting.option] = Json(value);
    }
    return Json(["kind": Json("channelOptions"), "provider": Json("atheme"), "channel": Json(s.name),
        "registered": Json(s.registered), "options": options]);
}

private Cap optionsCap(Job job, const ref Channel s) {
    if (!s.help.settingsRead) return verifiedFlagCap(job.identified, Offered.unknown, s, bit('s'));
    foreach (setting; SETTINGS)
        if (s.help.setting(setting.nativeName) == Offered.yes)
            return verifiedFlagCap(job.identified, Offered.yes, s, bit('s'));
    return Cap("unsupported", "option_unavailable");
}

private Json optionsCaps(Job job, const ref Channel s) {
    auto caps = Json.emptyObject;
    putCap(caps, ServiceAction.channelOptionList, Cap("allowed"));
    putCap(caps, ServiceAction.channelOptionSet, optionsCap(job, s));
    return caps;
}

private Ack optionAck(const string[] lines, string setting, string wire, string channel, Same same) {
    const enabled = wire != "OFF";
    const prefix = "The " ~ (wire == "OPS" ? "VERBOSE_OPS" : setting) ~ " flag ";
    if (setting == "ANTIFLOOD") {
        const success = wire == "OFF" ? "Flood protection turned off for %s."
            : "Flood protection turned on for %s with " ~ (wire == "ON" ? "default settings." : wire ~ " action.");
        return channelAck(lines, [Rule(success), Rule(prefix ~ "is already set for channel %s.", "unchanged")],
            channel, same);
    }
    // PRIVATE's native reply does not include the word "channel".
    const subject = setting == "PRIVATE" ? " for %s." : " for channel %s.";
    const rules = [
        Rule(prefix ~ (enabled ? "has been set" : "has been removed") ~ subject),
        Rule(prefix ~ (enabled ? "is already set" : "is not set") ~ subject, "unchanged"),
    ];
    return channelAck(lines, rules, channel, same);
}

private final class OptionsOperation : AthemeOperation {
    private bool changing;

    this(bool changing) { this.changing = changing; }

    override void start(Job job) {
        job.read(Channel.init, CHANNEL_CONTROL_READ, (Channel s) {
            if (!s.registered) { job.reject("channel_unregistered"); return; }
            if (!s.help.settingsRead) { job.txn.complete(ServiceStatus.unavailable, "help_unavailable"); return; }
            if (!s.optionsRead) { job.txn.complete(ServiceStatus.unconfirmed, "unrecognised_reply"); return; }
            auto view = optionsView(s);
            const revision = servicesRevision(job.txn, view);
            auto caps = optionsCaps(job, s);
            if (!changing) { job.txn.complete(ServiceStatus.confirmed, "", view, revision, caps); return; }
            if (!requireServicesRevision(job.txn, revision, view, caps)) return;
            const option = serviceParam(job.txn, "option");
            const value = serviceParam(job.txn, "value");
            foreach (i, setting; SETTINGS) {
                if (setting.option != option) continue;
                const cap = verifiedFlagCap(job.identified, s.help.setting(setting.nativeName), s, bit('s'));
                if (!job.permitted(cap)) return;
                const wire = optionWire(setting.nativeName, value);
                if (!wire.length) { job.reject("invalid_parameter"); return; }
                // AKILL requires a network privilege. This is not a staff action.
                if (wire == "AKILL") { job.reject("operator_privilege_required"); return; }
                // The stock ANTIFLOOD module accepts QUIET even when it has no
                // chanserv/quiet implementation to enforce it.
                if (wire == "QUIET" && s.help.command("QUIET") != Offered.yes) {
                    job.txn.complete(ServiceStatus.unavailable, "option_unavailable");
                    return;
                }
                const before = optionValue(s, i);
                if (!before.length) { job.txn.complete(ServiceStatus.unconfirmed, "unrecognised_reply"); return; }
                if (before == value) { job.reject("unchanged"); return; }
                setOption(job, s, i, value, wire);
                return;
            }
            job.txn.complete(ServiceStatus.unavailable, "option_unavailable");
        });
    }

    private static void setOption(Job job, Channel s, size_t index, string value, string wire) {
        const name = SETTINGS[index].nativeName;
        job.write("SET " ~ job.channel ~ " " ~ name ~ " " ~ wire, ServiceFrameKind.ordinary, (ServiceFrame w) {
            if (!frameComplete(w)) { job.incomplete(w, null); return; }
            auto ack = optionAck(servicePlainLines(w), name, wire, job.channel, job.same);
            const parts = ack.reason == "module_unavailable" ? CHANNEL_CONTROL_READ : Part.info | Part.status;
            job.read(s, parts, (Channel now, ServiceFrame f) {
                if (!frameComplete(f) || now.unrecognised || !now.optionsRead) {
                    job.unread(ack, null);
                    return;
                }
                auto view = optionsView(now);
                job.finish(ack, now.registered && optionValue(now, index) == value, view,
                    servicesRevision(job.txn, view), optionsCaps(job, now), null);
            });
        });
    }
}

private immutable Rule[] SYNC_RULES = [
    Rule("Sync complete for %s."),
    Rule("%s is currently empty.", "channel_not_in_use"),
];

private final class SyncOperation : AthemeOperation {
    override void start(Job job) {
        job.read(Channel.init, CHANNEL_CONTROL_READ, (Channel s) {
            auto view = channelView(s);
            if (!requireServicesRevision(job.txn, servicesRevision(job.txn, view), view, infoCaps(job, s))) return;
            if (!job.permitted(recoveryCap(job, s, "SYNC"))) return;
            job.write("SYNC " ~ job.channel, ServiceFrameKind.ordinary, (ServiceFrame w) {
                if (!frameComplete(w)) { job.incomplete(w, null); return; }
                // Emitted after Atheme's sync pass, even if no prefixes needed changing.
                auto ack = channelAck(servicePlainLines(w), SYNC_RULES, job.channel, job.same);
                const parts = ack.reason == "module_unavailable" ? CHANNEL_CONTROL_READ : Part.info | Part.status;
                job.read(s, parts, (Channel now, ServiceFrame f) {
                    if (!frameComplete(f) || now.unrecognised || !now.infoRead) {
                        job.unread(ack, null);
                        return;
                    }
                    auto view = channelView(now);
                    job.finish(ack, now.registered && !now.refusal.length, view,
                        servicesRevision(job.txn, view), infoCaps(job, now), null);
                });
            });
        });
    }
}

/// Ask the verified peer for this command's own help. An optional operator
/// form in the prose does not substitute for the supported self-only syntax.
private Offered parseChannelCommandHelp(ref Cursor c, string nick, string command, Same same) {
    if (takeRefusal(c, "", same) == "module_unavailable") return Offered.no;
    string line;
    string[] caps;
    if (!c.next(line) || !says(line, "***** %s Help *****", caps) || !same(caps[0], nick)) return Offered.unknown;
    bool heading, syntax, missing;
    while (c.next(line)) {
        if (line == "***** End of Help *****") {
            string extra;
            if (c.next(extra)) return Offered.unknown;
            if (missing && !heading && !syntax) return Offered.no;
            return !missing && heading && syntax ? Offered.yes : Offered.unknown;
        }
        if (line.startsWith("***** ")) return Offered.unknown;
        if (line == "Invalid " ~ nick ~ " command.") missing = true;
        if (line == "Help for " ~ command ~ ":") heading = true;
        if (heading && line == "Syntax: " ~ command ~ " <#channel>") syntax = true;
    }
    return Offered.unknown;
}

private void readChannelCommandHelp(Job job, string command, void delegate(Offered) done) {
    ServiceFrameSpec spec;
    spec.bodies = ["HELP " ~ command];
    job.txn.frame(spec, (ServiceFrame f) {
        if (!frameComplete(f)) { job.incomplete(f, null); return; }
        auto c = Cursor(servicePlainLines(f));
        done(parseChannelCommandHelp(c, job.txn.endpoint.nick, command, job.same));
    });
}

private Ack recoverAck(const(string)[] lines, string channel, string nick, Same same) {
    auto c = Cursor(lines);
    const refusal = takeRefusal(c, channel, same);
    string line, extra;
    if (refusal.length) return !c.next(extra) ? Ack(AckState.rejected, refusal) : Ack.init;
    if (!c.next(line) || c.next(extra)) return Ack.init;
    string[] caps;
    if (says(line, "%s is currently empty.", caps) && same(caps[0], channel))
        return Ack(AckState.rejected, "channel_not_in_use");
    if (says(line, "Recover complete for %s, ban exception %s added.", caps)) {
        if (!same(caps[0], channel)) return Ack.init;
        const mask = caps[1];
        const bang = mask.indexOf('!');
        const at = mask.indexOf('@');
        if (bang <= 0 || at <= bang + 1 || at + 1 >= mask.length || !same(mask[0 .. bang], nick))
            return Ack.init;
    } else if (!says(line, "Recover complete for %s.", caps) || !same(caps[0], channel)) return Ack.init;
    return Ack(AckState.accepted);
}

private final class RecoverOperation : AthemeOperation {
    override void start(Job job) {
        job.read(Channel.init, CHANNEL_CONTROL_READ, (Channel s) {
            auto view = channelView(s);
            const revision = servicesRevision(job.txn, view);
            auto caps = infoCaps(job, s);
            if (!requireServicesRevision(job.txn, revision, view, caps)) return;
            if (!job.permitted(recoveryCap(job, s, "RECOVER"))) return;
            readChannelCommandHelp(job, "RECOVER", (Offered offered) {
                if (!job.permitted(verifiedFlagCap(job.identified, offered, s, bit('R')))) return;
                // RECOVER is a last resort: it can strip other members' prefixes,
                // change live modes and bans, and invite the requesting user.
                const nick = job.txn.ownNick();
                job.write("RECOVER " ~ job.channel, ServiceFrameKind.ordinary, (ServiceFrame w) {
                    if (!frameComplete(w)) { job.incomplete(w, null); return; }
                    // Stock completion is emitted after the recovery pass. No
                    // INFO read proves those live effects; never surface its mask.
                    auto ack = recoverAck(servicePlainLines(w), job.channel, nick, job.same);
                    if (ack.state == AckState.none) { job.unread(ack, null); return; }
                    if (ack.state == AckState.accepted) view["recovered"] = Json(true);
                    job.finish(ack, ack.state == AckState.accepted, view, revision, caps, null);
                });
            });
        });
    }
}

/// The matching masks are deliberately discarded. Counts are proved by the
/// complete series, and a non-empty series must name this channel and self.
private bool parseBanMatches(ref Cursor c, string channel, string nick, Same same,
        string title, string noun, out uint count) {
    string line;
    string[] caps;
    if (c.peek(line) && says(line, title ~ " matching %s in %s:", caps)) {
        if (!same(caps[0], nick) || !same(caps[1], channel)) return false;
        c.next(line);
        while (c.peek(line) && line.startsWith("- ") && line.length > 2) {
            c.next(line);
            ++count;
        }
        if (!count) return false;
    }
    return c.next(line) && line == count.to!string ~ " " ~ noun ~ (count == 1 ? " found." : "s found.");
}

private bool parseBanSearch(ref Cursor c, string channel, string nick, Same same, bool replyCorrelated, out Json result) {
    uint bans, quiets;
    if (!parseBanMatches(c, channel, nick, same, "Bans", "ban", bans)) return false;
    string line;
    const hasQuiets = c.peek(line)
        && (line.startsWith("Quiets matching ") || line == "0 quiets found.");
    if (hasQuiets && !parseBanMatches(c, channel, nick, same, "Quiets", "quiet", quiets)) return false;

    bool identify, invite, key, moderated, full;
    while (c.next(line)) {
        string[] caps;
        if (says(line, "%s is blocking unidentified users from joining, and %s is not identified.", caps)
                && same(caps[0], channel) && same(caps[1], nick) && !identify) identify = true;
        else if (says(line, "%s is invite-only.", caps) && same(caps[0], channel) && !invite) invite = true;
        else if (says(line, "%s has a channel join key.", caps) && same(caps[0], channel) && !key) key = true;
        else if (((says(line, "%s is moderated and %s has no channel privileges.", caps)
                    && same(caps[0], channel) && same(caps[1], nick))
                || (says(line, "%s is moderated.", caps) && same(caps[0], channel))) && !moderated) moderated = true;
        else if (says(line, "%s is full.", caps) && same(caps[0], channel) && !full) full = true;
        else return false;
    }

    // Atheme's bare zero-count replies contain no channel or actor. A fence
    // orders those lines but does not identify the command they answered.
    if (!replyCorrelated && !(bans || quiets || identify || invite || key || moderated || full)) return false;
    result = Json(["kind": Json("channelBanSearch"), "provider": Json("atheme"), "channel": Json(channel),
        "banCount": Json(bans), "requiresIdentification": Json(identify), "inviteOnly": Json(invite),
        "hasKey": Json(key), "moderated": Json(moderated), "full": Json(full)]);
    if (hasQuiets) result["quietCount"] = Json(quiets);
    return true;
}

private final class BanSearchOperation : AthemeOperation {
    override void start(Job job) {
        readChannelCommandHelp(job, "BANSEARCH", (Offered offered) {
            if (!job.permitted(banSearchCap(offered))) return;
            const nick = job.txn.ownNick();
            if (!nick.length) { job.reject("identity_unavailable"); return; }
            ServiceFrameSpec spec;
            spec.bodies = ["BANSEARCH " ~ job.channel]; // No nick: never use user:auspex.
            job.txn.frame(spec, (ServiceFrame f) {
                if (!frameComplete(f)) { job.incomplete(f, null); return; }
                if (!job.same(nick, job.txn.ownNick()) || job.generation != job.txn.capabilityGeneration()) {
                    job.txn.complete(ServiceStatus.unconfirmed, "authority_changed");
                    return;
                }
                auto c = Cursor(servicePlainLines(f));
                string line;
                auto refusal = takeRefusal(c, job.channel, job.same);
                string[] caps;
                if (!refusal.length && c.peek(line)
                        && says(line, "%s is currently empty.", caps) && job.same(caps[0], job.channel)) {
                    c.next(line);
                    refusal = "channel_not_in_use";
                }
                if (refusal.length) {
                    if (c.next(line)) job.txn.complete(ServiceStatus.unconfirmed, "unrecognised_reply");
                    else job.txn.complete(refusal == "module_unavailable" ? ServiceStatus.unavailable : ServiceStatus.rejected,
                        refusal);
                    return;
                }
                Json view;
                // Learning our command's msgid is not enough: these replies
                // must actually have been attributed to it.
                const correlated = f.replyCorrelated && f.lines.all!(l => l.attribution == ServiceReplyAttribution.reply);
                if (!parseBanSearch(c, job.channel, nick, job.same, correlated, view)) {
                    job.txn.complete(ServiceStatus.unconfirmed, "unrecognised_reply");
                    return;
                }
                job.txn.complete(ServiceStatus.confirmed, "", view);
            });
        });
    }
}

private final class CloneUnsupportedOperation : AthemeOperation {
    override void start(Job job) {
        // Stock CLONE takes no section: it replaces ACL entries (including
        // AKICKs), copies metadata and replaces channel flags in one command.
        job.txn.complete(ServiceStatus.unavailable, CLONE_UNSUPPORTED);
    }
}

@("Atheme INFO options use the matching stock SET listing, not flags or similarly named commands")
unittest {
    Same same = (a, b) => icmp(a, b) == 0;
    auto c = Cursor(["Information on #room:", "Founder    : alice", "Flags      : SECURE PRIVATE",
        "*** End of Info ***", "***** ChanServ Help *****", "The following commands are available:",
        "  INFO            Displays information on registrations.", "  SET             Sets control flags.",
        "  NOSYNC          A different command.", "***** End of Help *****", "***** ChanServ Help *****",
        "Help for SET:", "The following subcommands are available:", "  PRIVATE         Hides channel information.",
        "  RESTRICTED      Restricts access to a channel.", "  SECUREFOUNDER   A different setting.",
        "***** End of Help *****"]);
    Channel s;
    s.name = "#room";
    assert(parseInfo(c, same, s) && s.optionsRead);
    s.help = readChannelHelp(c, "ChanServ", same);
    const options = optionsView(s)["options"];
    assert(options["privateChannel"].get!string == "on");
    assert(options["restricted"].get!string == "off");
    assert(options["secureOps"].type == Json.Type.undefined);
    assert(s.help.command("SYNC") == Offered.no);
}

@("Atheme INFO distinguishes native multivalued SET options and does not guess a hidden enforcement method")
unittest {
    Same same = (a, b) => icmp(a, b) == 0;
    Json options(string flags, string antiFlood, string status) {
        Channel s;
        s.name = "#room";
        auto c = Cursor(["Information on #room:", "Registered : Jan 01 2026 (1 day ago)",
            "Flags      : " ~ flags, antiFlood, "*** End of Info ***", status]);
        assert(parseParts(c, Part.info | Part.status, same, s));
        s.help.settingsRead = true;
        s.help.settings = ["GUARD", "PUBACL", "VERBOSE", "ANTIFLOOD"];
        return optionsView(s)["options"];
    }
    enum noAccess = "You have no special access to #room.";
    auto j = options("GUARD PUBACL VERBOSE_OPS ANTIFLOOD", "AntiFlood  : KICKBAN", noAccess);
    assert(j["guard"].get!string == "on" && j["pubAcl"].get!string == "on");
    assert(j["verbose"].get!string == "ops" && j["antiflood"].get!string == "kickBan");
    j = options("VERBOSE ANTIFLOOD", "AntiFlood  : AKILL", noAccess);
    assert(j["verbose"].get!string == "on" && j["antiflood"].get!string == "aKill");
    assert(options("PRIVATE ANTIFLOOD", "", noAccess)["antiflood"].type == Json.Type.undefined);
    assert(options("PRIVATE ANTIFLOOD", "", "You have access flags +A on #room.")["antiflood"].get!string == "on");
    assert(options("ANTIFLOOD", "AntiFlood  : UNRECOGNIZED", noAccess)["antiflood"].type == Json.Type.undefined);
    assert(options("VERBOSE VERBOSE_OPS", "", noAccess)["verbose"].type == Json.Type.undefined);
    assert(options("PUBACL", "", noAccess)["antiflood"].get!string == "off");
}

@("Atheme SENDOPS basis names the canonical channel and founder and requires ordinary ACL access")
unittest {
    Same same = (a, b) => icmp(a, b) == 0;
    bool eligible(string flags, string status, string age, out Json basis) {
        Channel s;
        s.name = "#room";
        auto c = Cursor(["Information on #ROOM:", "Founder    : alice", "Registered : " ~ age,
            "Flags      : " ~ flags, "*** End of Info ***", status]);
        return parseParts(c, Part.info | Part.status, same, s) && memoChannelBasis(s, basis);
    }
    Json pubAcl, sameBasis, privateAcl, denied;
    enum noAccess = "You have no special access to #ROOM.";
    assert(eligible("PRIVATE PUBACL", noAccess, "1 day ago", pubAcl));
    assert(eligible("PRIVATE PUBACL", noAccess, "2 days ago", sameBasis) && pubAcl == sameBasis);
    assert(pubAcl["channel"].get!string == "#ROOM" && pubAcl["founder"].get!string == "alice");
    assert(eligible("PRIVATE", "You have access flags +A on #ROOM.", "1 day ago", privateAcl));
    assert(privateAcl != pubAcl);
    assert(!eligible("PRIVATE", "You have access flags +a on #ROOM.", "1 day ago", denied));
    assert(!eligible("PUBACL", "You have access flags +A on #other.", "1 day ago", denied));
}

@("Atheme does not infer an OFF setting or live authority from an unrecognized reply")
unittest {
    Same same = (a, b) => icmp(a, b) == 0;
    foreach (flagsRow; ["", "Opzioni    : PRIVATE", "Flags      : private"]) {
        auto c = Cursor(["Information on #room:", "Registered : Jan 01 2026 (1 day ago)", flagsRow,
            "*** End of Info ***"]);
        Channel s;
        s.name = "#room";
        assert(parseInfo(c, same, s));
        assert(s.optionsRead == (flagsRow == ""));
        assert(!verifiedFlagCap(true, Offered.yes, s, bit('s')).requestable);
        s.statusRead = true;
        s.mine = bit('s');
        assert(!verifiedFlagCap(true, Offered.yes, s, bit('R')).requestable);
    }
    auto help = Cursor(["***** ChanServ Help *****", "The following commands are available:",
        "  SET             Sets control flags.", "  SYNC            Syncs channel status.",
        "***** End of Help *****", "***** ChanServ Help *****",
        "The following subcommands are available:", "  PRIVATE         Hides channel information."]);
    const proved = readChannelHelp(help, "ChanServ", same);
    assert(proved.command("SYNC") == Offered.yes && proved.setting("PRIVATE") == Offered.unknown);
}

@("Atheme option and sync acknowledgements bind the requested value and channel")
unittest {
    Same same = (a, b) => icmp(a, b) == 0;
    assert(optionAck(["The PRIVATE flag has been set for #ROOM."],
        "PRIVATE", "ON", "#room", same).state == AckState.accepted);
    assert(optionAck(["The PRIVATE flag has been set for channel #room."],
        "PRIVATE", "ON", "#room", same).state == AckState.none);
    assert(optionAck(["The RESTRICTED flag has been set for channel #room."],
        "RESTRICTED", "OFF", "#room", same).state == AckState.none);
    assert(channelAck(["Sync complete for #wrong."], SYNC_RULES, "#room", same).state == AckState.none);
    assert(channelAck(["#room is currently empty."], SYNC_RULES, "#room", same).reason == "channel_not_in_use");
    assert(optionAck(["The VERBOSE_OPS flag has been set for channel #room."],
        "VERBOSE", "OPS", "#room", same).state == AckState.accepted);
    assert(optionAck(["The VERBOSE flag has been set for channel #room."],
        "VERBOSE", "OPS", "#room", same).state == AckState.none);
    assert(optionAck(["Flood protection turned on for #ROOM with QUIET action."],
        "ANTIFLOOD", "QUIET", "#room", same).state == AckState.accepted);
    assert(optionAck(["Flood protection turned on for #room with KICKBAN action."],
        "ANTIFLOOD", "QUIET", "#room", same).state == AckState.none);
    const receipt = recoverAck(["Recover complete for #ROOM, ban exception alice!a@hidden added."],
        "#room", "Alice", same);
    assert(receipt.state == AckState.accepted && receipt.caps.length == 0);
    assert(recoverAck(["Recover complete for #ROOM, ban exception alice!a@hidden added."],
        "#room", "bob", same).state == AckState.none);
    assert(recoverAck(["Recover complete for #other."], "#room", "Alice", same).state == AckState.none);
    assert(recoverAck([], "#room", "Alice", same).state == AckState.none);
}

@("Atheme BANSEARCH accepts only native self syntax and bounded results for this actor and channel")
unittest {
    Same same = (a, b) => icmp(a, b) == 0;
    foreach (syntax; ["<#channel>", "<#channel> <target>"]) {
        auto c = Cursor(["***** ChanServ Help *****", "Help for BANSEARCH:", "Syntax: BANSEARCH " ~ syntax,
            "***** End of Help *****"]);
        assert(parseChannelCommandHelp(c, "ChanServ", "BANSEARCH", same)
            == (syntax == "<#channel>" ? Offered.yes : Offered.unknown));
    }
    auto missing = Cursor(["***** ChanServ Help *****", "Invalid ChanServ command.",
        "Use /msg ChanServ HELP for a ChanServ command listing.", "***** End of Help *****"]);
    assert(parseChannelCommandHelp(missing, "ChanServ", "BANSEARCH", same) == Offered.no);

    foreach (header; ["Bans matching ALICE in #ROOM:", "Bans matching bob in #room:", "Bans matching alice in #other:"]) {
        auto c = Cursor([header, "- *!*@hidden", "1 ban found.", "0 quiets found.", "#room has a channel join key."]);
        Json view;
        assert(parseBanSearch(c, "#room", "alice", same, false, view) == (header == "Bans matching ALICE in #ROOM:"));
        if (view.type == Json.Type.object) {
            assert(view["banCount"].get!long == 1 && view["hasKey"].get!bool);
            assert(!view.toString.canFind("hidden"));
        }
    }
    Json result;
    auto wrongCount = Cursor(["Bans matching alice in #room:", "- *!*@hidden", "2 bans found."]);
    assert(!parseBanSearch(wrongCount, "#room", "alice", same, false, result));
    auto wrongChannel = Cursor(["0 bans found.", "#other is invite-only."]);
    assert(!parseBanSearch(wrongChannel, "#room", "alice", same, true, result));
    auto noQuietsOnInsp = Cursor(["0 bans found.", "#room is moderated."]);
    assert(parseBanSearch(noQuietsOnInsp, "#room", "alice", same, false, result));
    assert(result["quietCount"].type == Json.Type.undefined);
    foreach (lines; [["0 bans found."], ["0 bans found.", "0 quiets found."]]) {
        auto unbound = Cursor(lines);
        assert(!parseBanSearch(unbound, "#room", "alice", same, false, result));
        auto correlated = Cursor(lines);
        assert(parseBanSearch(correlated, "#room", "alice", same, true, result));
    }
}

private immutable Rule[] REGISTER_RULES = [
    Rule("%s is now registered to %s."),
    Rule("%s is already registered to %s.", "already_registered"),
    Rule("%s is already registered.", "already_registered"),
    Rule("The channel %s must exist in order to register it.", "channel_not_in_use"),
    Rule("You must be in %s in order to register it.", "not_in_channel"),
    Rule("You must be a channel operator in %s in order to register it.", "not_channel_operator"),
    Rule("You have been restricted from registering channels by network staff.", "denied"),
    Rule("You have too many channels registered.", "channel_limit"),
    Rule("The system is currently too busy to process your registration, please try again later.", "service_busy"),
    Rule("You must verify your e-mail address before you may perform this operation.", "account_unconfirmed"),
    Rule("You need to verify your email address before you may register channels.", "account_unconfirmed"),
];

private final class RegisterOperation : AthemeOperation {
    override void start(Job job) {
        // REGISTER takes only the channel; a description would be dropped unsaid.
        if (serviceParam(job.txn, "description").length) { job.reject("description_unsupported"); return; }
        job.read(Channel.init, Part.info, (Channel s) {
            if (!requireServicesRevision(job.txn, servicesRevision(job.txn, channelView(s)))) return;
            if (!job.permitted(registerCap(job, s))) return;
            job.write("REGISTER " ~ job.channel, ServiceFrameKind.ordinary, (ServiceFrame w) {
                auto details = job.txn.details(w.lines);
                if (!frameComplete(w)) { job.incomplete(w, details); return; }
                auto ack = classify(servicePlainLines(w), REGISTER_RULES, job.channel, job.same);
                job.read(s, Part.info | Part.status, (Channel now, ServiceFrame f) {
                    if (!frameComplete(f) || now.unrecognised || !now.infoRead) { job.unread(ack, details); return; }
                    const mine = now.founder.split(", ").any!(n => job.same(n, job.txn.actor.account));
                    auto view = channelView(now);
                    job.finish(ack, now.registered && mine, view, servicesRevision(job.txn, view),
                        infoCaps(job, now), details);
                });
            });
        });
    }
}

/// `SET #c TOPICLOCK|KEEPTOPIC ON|OFF`. Atheme ties the two together: locking
/// also keeps the topic, and no longer keeping it also unlocks it.
private final class ToggleOperation : AthemeOperation {
    private bool topicLock;

    this(bool topicLock) { this.topicLock = topicLock; }

    override void start(Job job) {
        const setting = topicLock ? "TOPICLOCK" : "KEEPTOPIC";
        const enabled = serviceParam(job.txn, "enabled") == "true";
        job.read(Channel.init, Part.info | Part.status, (Channel s) {
            if (!requireServicesRevision(job.txn, servicesRevision(job.txn, channelView(s)))) return;
            if (!job.permitted(flagCap(job.identified, job.offered("SET " ~ setting), s, bit('s')))) return;
            if ((topicLock ? s.topicLock : s.keepTopic) == enabled) { job.reject("unchanged"); return; }
            const rules = [
                Rule("The " ~ setting ~ " flag has been " ~ (enabled ? "set" : "removed") ~ " for channel %s."),
                Rule("The " ~ setting ~ " flag is " ~ (enabled ? "already set" : "not set") ~ " for channel %s.",
                    "unchanged"),
            ];
            job.write("SET " ~ job.channel ~ " " ~ setting ~ (enabled ? " ON" : " OFF"), ServiceFrameKind.ordinary,
                    (ServiceFrame w) {
                auto details = job.txn.details(w.lines);
                if (!frameComplete(w)) { job.incomplete(w, details); return; }
                auto ack = classify(servicePlainLines(w), rules, job.channel, job.same);
                job.read(s, Part.info, (Channel now, ServiceFrame f) {
                    if (!frameComplete(f) || now.unrecognised || !now.infoRead) { job.unread(ack, details); return; }
                    auto view = channelView(now);
                    job.finish(ack, now.registered && (topicLock ? now.topicLock : now.keepTopic) == enabled, view,
                        servicesRevision(job.txn, view), infoCaps(job, now), details);
                });
            });
        });
    }
}

private immutable Rule[] TOPIC_RULES = [
    Rule("Topic set to %s on %s."),
    Rule("The new topic is invalid or too long.", "topic_too_long"),
    Rule("The topic may not contain specific control chars, these include color, bold, italic and reverse.",
        "topic_formatting_unsupported"),
    Rule("%s is currently empty.", "channel_not_in_use"),
];

/// function.c `validtopic`.
private enum size_t TOPIC_MAX = 450;

/// The exact topic from the verified ChanServ or its own server.
private bool topicSeen(const ref ServiceFrame f, const ServicesEndpoint ep, string channel, string topic, Same same) {
    foreach (ref e; f.effects) {
        if (e.command != "TOPIC" || e.params.length < 2 || !same(e.params[0], channel) || e.params[1] != topic) continue;
        const bang = e.prefix.indexOf('!');
        const at = e.prefix.lastIndexOf('@');
        if (bang > 0 && at > bang) {
            if (same(e.prefix[0 .. bang], ep.nick) && e.prefix[bang + 1 .. at] == ep.ident
                    && icmp(e.prefix[at + 1 .. $], ep.host) == 0) return true;
        } else if (ep.server.length && icmp(e.prefix, ep.server) == 0) return true;
    }
    return false;
}

private final class TopicOperation : AthemeOperation {
    override void start(Job job) {
        const topic = serviceParam(job.txn, "topic");
        if (!topic.length) { job.reject("empty_topic_unsupported"); return; }
        if (!canonicalSpacing(topic)) { job.reject("noncanonical_spacing"); return; }
        const limit = job.txn.isupport("TOPICLEN");
        if (topic.length > TOPIC_MAX || (isNumber(limit) && topic.length > limit.to!size_t)) {
            job.reject("topic_too_long");
            return;
        }
        job.read(Channel.init, Part.info | Part.status, (Channel s) {
            auto view = channelView(s);
            const revision = servicesRevision(job.txn, view);
            if (!requireServicesRevision(job.txn, revision)) return;
            if (!job.permitted(flagCap(job.identified, job.offered("TOPIC"), s, bit('t')))) return;
            const ep = job.txn.endpoint;
            ServiceFrameTerminal terminal = (const ref ServiceFrame f) =>
                topicSeen(f, ep, job.channel, topic, job.same)
                || classify(servicePlainLines(f), TOPIC_RULES, job.channel, job.same).state != AckState.none;
            job.write("TOPIC " ~ job.channel ~ " " ~ topic, ServiceFrameKind.observe, (ServiceFrame w) {
                auto details = job.txn.details(w.lines);
                if (!frameComplete(w)) {
                    if (w.outcome == ServiceFrameOutcome.deadline && job.txn.dispatched) w.reason = "no_effect_observed";
                    job.incomplete(w, details);
                    return;
                }
                auto ack = classify(servicePlainLines(w), TOPIC_RULES, job.channel, job.same);
                if (ack.state != AckState.rejected && topicSeen(w, ep, job.channel, topic, job.same)) {
                    // INFO has no topic: this one was seen, and is not part of the revision.
                    view["topic"] = Json(topic);
                    job.txn.complete(ServiceStatus.confirmed, "", view, revision, infoCaps(job, s), details);
                    return;
                }
                // Outside the channel ChanServ says so, but nobody shows us the topic.
                job.unread(ack, details);
            }, terminal);
        });
    }
}

// ── Access list ───────────────────────────────────────────────────────────

/// WHY can describe private masks and ban reasons. Project only proven
/// group origins of the actor, and never use a WHY answer as write authority.
private string[] whyGroups(const string[] lines, const ref Channel s, string nick, Same same) {
    string[] groups;
    foreach (line; lines) {
        string[] caps;
        if (!says(line, "%s has flags %s in %s because they are a member of %s.", caps)) continue;
        if (!same(caps[0], nick) || !same(caps[2], s.name)) return null;
        Flags flags;
        if (!parseFlags(caps[1], flags) || (flags & ~s.mine) != 0) continue;
        try groupIdentifier(caps[3]);
        catch (Exception) continue;
        foreach (ref row; s.rows)
            if (!row.banOnly && row.flags == flags && same(row.mask, caps[3])
                    && !groups.any!(g => same(g, row.mask))) groups ~= row.mask;
    }
    return groups;
}

private final class AccessListOperation : AthemeOperation {
    override void start(Job job) {
        job.read(Channel.init, Part.info | Part.status | Part.flags | Part.commands | Part.roles, (Channel s) {
            const read = !s.registered || s.listRead;
            auto view = accessView(job, s);
            const nick = job.txn.ownNick();
            if (!s.listRead || !s.statusRead || !nick.length || !job.identified()
                    || job.offered("WHY") != Offered.yes || !s.rows.any!(r => r.mask.startsWith("!"))) {
                job.txn.complete(read ? ServiceStatus.confirmed : ServiceStatus.unconfirmed, read ? "" : s.listRefusal,
                    view, accessRevision(job, s), accessCaps(job, s));
                return;
            }
            const body = "WHY " ~ job.channel;
            if (!job.txn.fits(body)) {
                job.txn.complete(ServiceStatus.confirmed, "", view, accessRevision(job, s), accessCaps(job, s));
                return;
            }
            ServiceFrameSpec spec;
            spec.bodies = [body];
            job.txn.frame(spec, (ServiceFrame f) {
                if (!frameComplete(f)) return job.incomplete(f, null);
                if (job.generation != job.txn.capabilityGeneration() || !job.same(nick, job.txn.ownNick())) {
                    job.txn.complete(ServiceStatus.stale, "authority_changed");
                    return;
                }
                auto groups = whyGroups(servicePlainLines(f), s, nick, job.same);
                if (groups.length) {
                    auto origins = Json.emptyArray;
                    foreach (name; groups) origins ~= Json(name);
                    view["actorGroups"] = origins;
                }
                job.txn.complete(ServiceStatus.confirmed, "", view, accessRevision(job, s), accessCaps(job, s));
            });
        });
    }
}

@("Atheme WHY emits only corroborated group origins of this actor and channel")
unittest {
    bool same(string a, string b) { return icmp(a, b) == 0; }
    Channel s;
    s.name = "#project";
    s.mine = bit('v') | bit('A');
    s.rows = [AccessRow(1, "!team", bit('v'))];
    enum grant = "ALICE has flags +v in #project because they are a member of !TEAM.";
    assert(whyGroups([grant, "Ban reason: hidden", "alice has flags +A in #project because they match the mask *!*@host."],
        s, "alice", &same) == ["!team"]);
    assert(!whyGroups([grant, "alice has flags +v in #other because they are a member of !team."], s, "alice", &same).length);
    assert(!whyGroups(["alice has flags +v in #project because they are a member of !other."], s, "alice", &same).length);
}

private immutable Rule[] FLAGS_RULES = [
    Rule("Flags %s were set on %s in %s."),
    Rule("Channel access to %s for %s unchanged.", "unchanged"),
    Rule("You are not allowed to set %s on %s in %s.", "flags_not_permitted"),
    Rule("You may not remove a founder's +f access.", "founder_protected"),
    Rule("You may not remove the last founder.", "founder_protected"),
    Rule("%s does not wish to be added to channel access lists (NEVEROP set).", "target_refuses_access"),
    Rule("Channel %s access list is full.", "list_full"),
    Rule("No valid flags given, use %s", "invalid_flags"),
];

private final class AccessChangeOperation : AthemeOperation {
    private bool removing;

    this(bool removing) { this.removing = removing; }

    override void start(Job job) {
        const account = serviceParam(job.txn, "account");
        const targetNick = serviceParam(job.txn, "targetNick");
        const value = serviceParam(job.txn, "value");
        if (serviceParam(job.txn, "provider") != "flags") {
            job.txn.complete(ServiceStatus.unavailable, "provider_unavailable");
            return;
        }
        // `$`, `=` and `?` address something other than the account of that name.
        if (!isAccountName(account)) { job.reject("target_unsupported"); return; }
        Flags add, remove;
        if (!removing && !parseChange(value, add, remove)) { job.reject("invalid_flags"); return; }
        job.read(Channel.init, Part.info | Part.status | Part.flags, (Channel s) {
            const revision = accessRevision(job, s);
            if (!requireServicesRevision(job.txn, revision, accessView(job, s), accessCaps(job, s))) return;
            AccessRow before;
            bool had;
            foreach (r; s.rows)
                if (job.same(r.mask, account)) { before = r; had = true; break; }
            if (removing) {
                if (!had) { job.txn.complete(ServiceStatus.stale, "entry_absent"); return; }
                remove = before.flags;
            }
            // Only a fresh WHOIS proves an account that has no entry yet.
            if (!had && !targetNick.length) { job.reject("target_unverified"); return; }
            const self = job.same(account, job.txn.actor.account);
            // flags.c: without +f only one's own entry, only entirely, only as `-*`.
            const resign = removing && self && job.identified && s.statusRead
                && !(s.mine & (bit('F') | bit('f') | bit('b'))) && !(before.flags & (bit('F') | bit('b')));
            if (!resign) {
                if (!job.permitted(accessCap(job.identified, s))) return;
                const why = accessRefusal(s, self, before.flags, add, remove);
                if (why.length) { job.reject(why); return; }
                s.roles = rolesOf(job.txn.serviceFact(FACT_ROLES));
                if (add & ~grantable(s, prefixModes(job.txn), true)) { job.reject("unknown_flag"); return; }
            }
            const wanted = (before.flags | add) & ~remove;
            const subject = had ? before.mask : account;
            const wire = resign ? "-*" : flagsWire(add & ~before.flags, remove & before.flags);
            verifyServicesTarget(job.txn, account, targetNick, (bool targetOk) {
                if (!targetOk) return;
                job.write("FLAGS " ~ job.channel ~ " " ~ subject ~ " " ~ wire, ServiceFrameKind.ordinary,
                        (ServiceFrame w) {
                    auto details = job.txn.details(w.lines);
                    if (!frameComplete(w)) { job.incomplete(w, details); return; }
                    auto ack = classify(servicePlainLines(w), FLAGS_RULES, job.channel, job.same);
                    // A nick grouped to someone else would be named here.
                    const named = ack.state != AckState.accepted
                        || (ack.caps.length == 3 && job.same(ack.caps[1], subject));
                    // Giving up one's own flags changes what STATUS and FLAGS answer.
                    job.read(s, Part.status | Part.flags, (Channel now, ServiceFrame f) {
                        if (!frameComplete(f) || now.unrecognised) { job.unread(ack, details); return; }
                        if (!now.listRead) {
                            // Without +A the list is closed to us, but STATUS still tells our own flags.
                            if (self && now.statusRead && ack.state == AckState.accepted && now.mine == wanted)
                                job.txn.complete(ServiceStatus.confirmed, "", accessView(job, now),
                                    accessRevision(job, now), accessCaps(job, now), details);
                            else job.unread(ack, details);
                            return;
                        }
                        Flags after;
                        foreach (r; now.rows) if (job.same(r.mask, subject)) { after = r.flags; break; }
                        now.roles = s.roles;
                        job.finish(ack, named && after == wanted, accessView(job, now), accessRevision(job, now),
                            accessCaps(job, now), details);
                    });
                });
            });
        });
    }
}

// ── Mode lock ─────────────────────────────────────────────────────────────

/// INFO's lock can lose its end on a full IRC line from here on.
private enum size_t LOCK_TEXT_SAFE = 350;
/// set_mlock.c: 23 key bytes in both releases, 350 for any other value.
private enum size_t KEY_MAX = 23;
private enum size_t LOCK_PARAM_MAX = 350;

private char modeType(string chanmodes, char mode) {
    const groups = chanmodes.split(',');
    if (groups.length < 4) return 0;
    foreach (i, g; groups[0 .. 4]) if (g.canFind(mode)) return cast(char) ('A' + i);
    return 0;
}

/// `+ntlk-s 10 *`: a value for each locked-on mode that takes one.
private bool parseLocks(string text, string chanmodes, out Lock[] locks) {
    const w = words(text);
    if (!w.length) return true;
    size_t used = 1;
    bool adding, signed;
    foreach (char c; w[0]) {
        if (c == '+' || c == '-') { adding = c == '+'; signed = true; continue; }
        const type = modeType(chanmodes, c);
        if (!signed || !type) return false;
        auto l = Lock(adding, c);
        if (adding && type != 'D') {
            if (used >= w.length) return false;
            l.param = w[used++];
            if (c == 'k') l.param = "";
        }
        locks ~= l;
    }
    return used == w.length;
}

/// Applies a reviewed change to the whole lock, because services only take the
/// whole lock. "" and the command argument, or why not.
private string planLocks(const Lock[] current, string change, string modes, string chanmodes, string prefixes,
        size_t keyLimit, out Lock[] planned, out string wire) {
    const w = words(modes);
    if (!w.length) return "empty_change";
    size_t used = 1;
    bool adding = true;
    Lock[] asked;
    foreach (char c; w[0]) {
        if (c == '+' || c == '-') { adding = c == '+'; continue; }
        if (!isAlpha(c)) return "invalid_mode";
        if (prefixes.canFind(c)) return "status_mode_unsupported";
        const type = modeType(chanmodes, c);
        if (!type) return "unknown_mode";
        if (type == 'A') return "list_mode_unsupported";
        if (asked.any!(l => l.mode == c)) return "duplicate_mode";
        auto l = Lock(adding, c);
        if (change == "remove") {
            if (!current.any!(o => o.mode == c && o.adding == adding)) return "lock_absent";
        } else if (adding && type != 'D') {
            if (used >= w.length) return "missing_parameter";
            l.param = w[used++];
            if (c == 'k' && (l.param.length > keyLimit || l.param[0] == ':' || l.param.canFind(',')))
                return "invalid_parameter";
            if (c == 'l' && (!isNumber(l.param) || l.param[0] == '0')) return "invalid_parameter";
            if (l.param.length > LOCK_PARAM_MAX) return "invalid_parameter";
        }
        asked ~= l;
    }
    if (!asked.length) return "empty_change";
    if (used != w.length) return "unexpected_parameter";
    // `*` stands for a key we cannot repeat: leaving it out would drop it.
    const keyLocked = current.any!(l => l.mode == 'k' && l.adding);
    if (keyLocked && !asked.any!(l => l.mode == 'k')) return "key_lock_hidden";
    if (change != "set")
        foreach (l; current) if (!asked.any!(o => o.mode == l.mode)) planned ~= l;
    if (change != "remove") planned ~= asked;
    // A key is always sent as a change: whether it is the same one is unknown.
    if (sameLocks(planned, current) && !asked.any!(l => l.mode == 'k' && l.adding)) return "unchanged";
    string values;
    foreach (sign; [true, false]) {
        if (!planned.any!(l => l.adding == sign)) continue;
        wire ~= sign ? '+' : '-';
        foreach (l; planned) {
            if (l.adding != sign) continue;
            wire ~= l.mode;
            if (l.param.length) values ~= " " ~ l.param;
        }
    }
    // Never without an argument: 7.x then reads the previous command's.
    wire = wire.length ? wire ~ values : "+";
    return "";
}

/// Keys compare by presence only.
private bool sameLocks(const Lock[] a, const Lock[] b) {
    bool within(const Lock[] x, const Lock[] y) {
        return x.all!(l => y.any!(o => o.adding == l.adding && o.mode == l.mode
            && (l.mode == 'k' || o.param == l.param)));
    }
    return a.length == b.length && within(a, b) && within(b, a);
}

private Json locksView(const ref Channel s, const Lock[] locks) {
    auto j = Json.emptyObject;
    j["kind"] = Json("modeLocks");
    j["provider"] = Json("atheme");
    j["channel"] = Json(s.name);
    j["registered"] = Json(s.registered);
    auto rows = Json.emptyArray;
    foreach (l; locks) {
        auto o = Json.emptyObject;
        o["mode"] = Json([l.mode].idup);
        o["adding"] = Json(l.adding);
        if (l.param.length) o["parameter"] = Json(l.param);
        o["sensitive"] = Json(l.mode == 'k');
        rows ~= o;
    }
    j["locks"] = rows;
    return j;
}

private Json locksCaps(Job job, const ref Channel s) {
    auto caps = Json.emptyObject;
    putCap(caps, ServiceAction.channelModeLockList, Cap("allowed"));
    putCap(caps, ServiceAction.channelModeLockChange,
        flagCap(job.identified, job.offered("SET MLOCK"), s, bit('s')));
    return caps;
}

/// The whole lock from INFO, or why it is not known.
private string locksOf(Job job, const ref Channel s, out Lock[] locks) {
    const chanmodes = job.txn.isupport("CHANMODES");
    if (chanmodes.split(',').length < 4) return "chanmodes_unknown";
    if (s.lockCut || s.lockText.length >= LOCK_TEXT_SAFE) return "mode_lock_incomplete";
    return parseLocks(s.lockText, chanmodes, locks) ? "" : "unrecognised_reply";
}

private final class LockListOperation : AthemeOperation {
    override void start(Job job) {
        job.read(Channel.init, Part.info | Part.status | Part.commands, (Channel s) {
            Lock[] locks;
            const why = locksOf(job, s, locks);
            if (why.length) { job.txn.complete(ServiceStatus.unconfirmed, why); return; }
            auto view = locksView(s, locks);
            job.txn.complete(ServiceStatus.confirmed, "", view, servicesRevision(job.txn, view), locksCaps(job, s));
        });
    }
}

private immutable Rule[] LOCK_RULES = [
    Rule("The MLOCK for %s has been set to %s."),
    Rule("The MLOCK for %s has been removed."),
    Rule("You need to specify a value for mode +%s.", "missing_parameter"),
    Rule("MLOCK key is too long (%s).", "invalid_parameter"),
    Rule("MLOCK key contains invalid characters.", "invalid_parameter"),
    Rule("You must specify a positive integer for limit.", "invalid_parameter"),
    Rule("Invalid value %s for mode +%s.", "invalid_parameter"),
    Rule("You may only alter +%s modes.", "mode_not_permitted"),
];

private final class LockChangeOperation : AthemeOperation {
    override void start(Job job) {
        const change = serviceParam(job.txn, "change");
        const modes = serviceParam(job.txn, "modes");
        job.read(Channel.init, Part.info | Part.status, (Channel s) {
            Lock[] locks;
            const unknown = locksOf(job, s, locks);
            if (unknown.length) { job.txn.complete(ServiceStatus.unavailable, unknown); return; }
            if (!requireServicesRevision(job.txn, servicesRevision(job.txn, locksView(s, locks)))) return;
            if (!job.permitted(flagCap(job.identified, job.offered("SET MLOCK"), s, bit('s')))) return;
            const advertised = job.txn.isupport("KEYLEN");
            const keyLimit = isNumber(advertised) && advertised.to!size_t < KEY_MAX ? advertised.to!size_t : KEY_MAX;
            Lock[] planned;
            string wire;
            const why = planLocks(locks, change, modes, job.txn.isupport("CHANMODES"), prefixModes(job.txn), keyLimit,
                planned, wire);
            if (why.length) {
                job.txn.complete(why == "lock_absent" ? ServiceStatus.stale : ServiceStatus.rejected, why);
                return;
            }
            // No raw text in any outcome: a refusal can quote the key.
            job.write("SET " ~ job.channel ~ " MLOCK " ~ wire, ServiceFrameKind.ordinary, (ServiceFrame w) {
                if (!frameComplete(w)) { job.incomplete(w, null); return; }
                auto ack = classify(servicePlainLines(w), LOCK_RULES, job.channel, job.same);
                job.read(s, Part.info, (Channel now, ServiceFrame f) {
                    Lock[] after;
                    if (!frameComplete(f) || now.unrecognised || !now.infoRead || locksOf(job, now, after).length) {
                        job.unread(ack, null);
                        return;
                    }
                    auto view = locksView(now, after);
                    job.finish(ack, now.registered && sameLocks(after, planned), view,
                        servicesRevision(job.txn, view), locksCaps(job, now), null);
                });
            });
        });
    }
}

// ── AKICK ─────────────────────────────────────────────────────────────────

/// Longest `nick!user@host` that `validhostmask` accepts in both releases (7.2:
/// 32 + 12 + 64 + 1). `pretty_mask` returns an accepted mask untouched, however
/// long its parts are; only a refused one is cut part by part.
private enum size_t MASK_MAX = 109;
/// The shorter release's NICKLEN: a longer bare name would be cut.
private enum size_t NAME_MAX = 32;

/// The entry `mask` will create, or why it is refused. A bare name is an
/// account or nick; `user@host` gets the `*!` services would add.
private string banMask(string mask, out string exact) {
    if (mask.canFind('#')) return "realname_mask_unsupported";
    if (!mask.length || "$!=?,-:@".canFind(mask[0]) || mask.canFind('\\')) return "invalid_mask";
    if (!mask.canFind('@')) {
        if (mask.any!(ch => "!*?.:/".canFind(ch))) return "invalid_mask";
        if (mask.length > NAME_MAX) return "mask_too_long";
        exact = mask;
        return "";
    }
    exact = mask.canFind('!') ? mask : "*!" ~ mask;
    const bang = exact.indexOf('!');
    const at = exact.indexOf('@');
    if (bang <= 0 || at <= bang + 1 || at + 1 >= exact.length || exact[bang + 1 .. $].canFind('!')
            || exact[at + 1 .. $].canFind('@') || exact.canFind("**") || exact.canFind("*?*")) return "invalid_mask";
    if (exact.length > MASK_MAX) return "mask_too_long";
    if (exact.all!(ch => "*?.:!@".canFind(ch))) return "mask_too_broad";
    return "";
}

private Json akickView(const ref Channel s) {
    auto j = Json.emptyObject;
    j["kind"] = Json("channelAkicks");
    j["provider"] = Json("atheme");
    j["channel"] = Json(s.name);
    j["registered"] = Json(s.registered);
    auto rows = Json.emptyArray;
    foreach (r; s.akicks) {
        auto o = Json.emptyObject;
        o["id"] = Json(r.number.to!string);
        o["mask"] = Json(r.mask);
        if (r.reason.length) o["reason"] = Json(r.reason);
        rows ~= o;
    }
    j["entries"] = rows;
    return j;
}

private Json akickCaps(Job job, const ref Channel s) {
    auto caps = Json.emptyObject;
    putCap(caps, ServiceAction.channelAkickList, !s.akickRefusal.length ? Cap("allowed")
        : Cap(s.akickRefusal == "module_unavailable" ? "unsupported" : "denied", s.akickRefusal));
    const cap = akickCap(job, s);
    putCap(caps, ServiceAction.channelAkickAdd, cap);
    putCap(caps, ServiceAction.channelAkickRemove, cap);
    return caps;
}

private Cap akickCap(Job job, const ref Channel s) {
    // The list came from the same command.
    const offered = s.akicksRead ? Offered.yes
        : s.akickRefusal == "module_unavailable" ? Offered.no : job.offered("AKICK");
    return flagCap(job.identified, offered, s, bit('f') | bit('r'));
}

/// Answers the request when a registered channel's list was refused.
private bool akicksUsable(Job job, const ref Channel s) {
    if (!s.registered || s.akicksRead) return true;
    job.txn.complete(s.akickRefusal == "module_unavailable" ? ServiceStatus.unavailable : ServiceStatus.rejected,
        s.akickRefusal, Json.undefined, "", akickCaps(job, s));
    return false;
}

private final class AkickListOperation : AthemeOperation {
    override void start(Job job) {
        job.read(Channel.init, Part.info | Part.status | Part.akick, (Channel s) {
            if (!akicksUsable(job, s)) return;
            auto view = akickView(s);
            job.txn.complete(ServiceStatus.confirmed, "", view, servicesRevision(job.txn, view), akickCaps(job, s));
        });
    }
}

private immutable Rule[] AKICK_ADD_RULES = [
    Rule("AKICK on %s was successfully added to the AKICK list for %s."),
    Rule("The more general mask %s is already on the AKICK list for %s", "already_covered"),
    Rule("%s is already on the AKICK list for %s", "already_exists"),
    Rule("%s already has flags %s on %s", "target_has_access"),
    Rule("%s is neither a nickname nor a hostmask.", "invalid_mask"),
    Rule("Channel %s access list is full.", "list_full"),
];

private immutable Rule[] AKICK_DEL_RULES = [
    Rule("%s has been removed from the AKICK list for %s."),
    Rule("%s is not on the AKICK list for %s, however %s is.", "entry_absent"),
    Rule("%s is not on the AKICK list for %s.", "entry_absent"),
];

private final class AkickChangeOperation : AthemeOperation {
    private bool adding;

    this(bool adding) { this.adding = adding; }

    override void start(Job job) {
        string mask;
        if (adding) {
            const why = banMask(serviceParam(job.txn, "mask"), mask);
            if (why.length) { job.reject(why); return; }
        }
        const entry = serviceParam(job.txn, "entry");
        const reason = serviceParam(job.txn, "reason").strip;
        job.read(Channel.init, Part.info | Part.status | Part.akick, (Channel s) {
            if (!akicksUsable(job, s)) return;
            if (!requireServicesRevision(job.txn, servicesRevision(job.txn, akickView(s)))) return;
            if (!job.permitted(akickCap(job, s))) return;
            // By mask only: numbers move when somebody else edits the list.
            bool listed;
            foreach (r; s.akicks)
                if (job.same(r.mask, adding ? mask : entry)) { listed = true; if (!adding) mask = r.mask; break; }
            if (adding && listed) { job.reject("already_exists"); return; }
            if (!adding && !listed) { job.txn.complete(ServiceStatus.stale, "entry_absent"); return; }
            // `!P` is explicit: no network default expiry, and a reason which
            // starts with `!T` stays a reason.
            const body = "AKICK " ~ job.channel ~ (adding ? " ADD " ~ mask ~ " !P" ~ (reason.length ? " " ~ reason : "")
                : " DEL " ~ mask);
            job.write(body, ServiceFrameKind.ordinary, (ServiceFrame w) {
                auto details = job.txn.details(w.lines);
                if (!frameComplete(w)) { job.incomplete(w, details); return; }
                auto ack = classify(servicePlainLines(w), adding ? AKICK_ADD_RULES : AKICK_DEL_RULES, job.channel,
                    job.same);
                // A bare name is stored as its account, or as `name!*@*`.
                auto stored = mask;
                bool named = true;
                if (ack.state == AckState.accepted) {
                    if (adding && !mask.canFind('@')) stored = ack.caps[0];
                    else named = job.same(ack.caps[0], mask);
                }
                job.read(s, Part.akick, (Channel now, ServiceFrame f) {
                    if (!frameComplete(f) || now.unrecognised || !now.akicksRead) { job.unread(ack, details); return; }
                    const present = now.akicks.any!(r => job.same(r.mask, stored));
                    auto view = akickView(now);
                    job.finish(ack, named && present == adding, view, servicesRevision(job.txn, view),
                        akickCaps(job, now), details);
                });
            });
        });
    }
}

// ── Registration ──────────────────────────────────────────────────────────

/// Adds the Atheme adapter of every channel* action. Each answers only for an
/// Atheme ChanServ, so Anope networks keep theirs.
void registerAthemeChannelOperations() {
    enum provider = ServicesProvider.atheme;
    registerServicesOperation(provider, ServiceAction.channelInfo, new InfoOperation);
    registerServicesOperation(provider, ServiceAction.channelRegister, new RegisterOperation);
    registerServicesOperation(provider, ServiceAction.channelAccessList, new AccessListOperation);
    registerServicesOperation(provider, ServiceAction.channelAccessSet, new AccessChangeOperation(false));
    registerServicesOperation(provider, ServiceAction.channelAccessRemove, new AccessChangeOperation(true));
    registerServicesOperation(provider, ServiceAction.channelTopicSet, new TopicOperation);
    registerServicesOperation(provider, ServiceAction.channelTopicLock, new ToggleOperation(true));
    registerServicesOperation(provider, ServiceAction.channelKeepTopic, new ToggleOperation(false));
    registerServicesOperation(provider, ServiceAction.channelModeLockList, new LockListOperation);
    registerServicesOperation(provider, ServiceAction.channelModeLockChange, new LockChangeOperation);
    registerServicesOperation(provider, ServiceAction.channelAkickList, new AkickListOperation);
    registerServicesOperation(provider, ServiceAction.channelAkickAdd, new AkickChangeOperation(true));
    registerServicesOperation(provider, ServiceAction.channelAkickRemove, new AkickChangeOperation(false));
    registerServicesOperation(provider, ServiceAction.channelOptionList, new OptionsOperation(false));
    registerServicesOperation(provider, ServiceAction.channelOptionSet, new OptionsOperation(true));
    registerServicesOperation(provider, ServiceAction.channelSync, new SyncOperation);
    registerServicesOperation(provider, ServiceAction.channelRecover, new RecoverOperation);
    registerServicesOperation(provider, ServiceAction.channelBanSearch, new BanSearchOperation);
    auto clone = new CloneUnsupportedOperation;
    registerServicesOperation(provider, ServiceAction.channelClonePreview, clone);
    registerServicesOperation(provider, ServiceAction.channelClone, clone);
}
