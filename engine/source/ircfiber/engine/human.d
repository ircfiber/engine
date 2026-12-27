/// Single-use user posts and the idempotent *receipt-only* delivery journal.
module ircfiber.engine.human;

import core.time : seconds, msecs;
import std.algorithm : splitter;
import std.string : indexOf;
import std.process : environment;
import vibe.core.core : runTask, sleep;
import vibe.data.json : Json, parseJsonString;
import ircfiber.agentbot.human : HumanReference, bodyDigest, humanMsgid;
import ircfiber.models.irc_event : IRCRawEvent;
import ircfiber.agentbot.rpc : agentRpc;
import ircfiber.storage.redis : RedisStorage;

bool humanEnabled() { return environment.get("IRCFIBER_AGENTBOT_URL", "").length != 0; }

/// This call spends the controller's one-use grant after it has rechecked
/// revocation, session and current identity. A lost reply is never retried.
string redeemHuman(const ref HumanReference p) {
    auto response = agentRpc("/human/check", p.check());
    if (response.type != Json.Type.object || response["ok"] != Json(true)
            || response["text"].type != Json.Type.string) return null;
    // The socket writer verifies the exact digest and wire budget at admission.
    return response["text"].get!string;
}

enum echoTag = "+ircfiber.com/echo";

/// Only original wire input enters here, before the engine's normal event
/// transforms. Match the exact prefix and all fields, not just nick or text.
bool matchesHumanEcho(const ref HumanReference p, string line, ref IRCRawEvent event, string prefix) {
    if (!line.length || line[0] != '@' || !prefix.length || event.prefix != prefix
            || event.command != "PRIVMSG" || event.getTag("account") != p.account
            || !humanMsgid(event.getTag("msgid")) || event.getTag("+reply") != p.reply
            || event.hasTag("+reply") != (p.reply.length != 0)) return false;
    auto params = event.getParams();
    if (params.length != 2 || params[0] != p.channel || bodyDigest(params[1]) != p.textSha256) return false;
    const end = line.indexOf(' ');
    if (end < 2) return false;
    bool[string] seen;
    foreach (token; line[1 .. end].splitter(';')) {
        const eq = token.indexOf('=');
        const key = eq < 0 ? token : token[0 .. eq];
        if (!key.length || key in seen || key == "batch" || key == "bot" || key == "+bot"
                || key == "+draft/edit" || key == "draft/edit" || key == "draft/event-playback") return false;
        seen[key] = true;
    }
    return true;
}

version (AgentBotHumanTest) {
    // The test process cannot see, send or delete another engine's receipts.
    private string receipts() {
        import std.uuid : randomUUID;
        static string key;
        if (!key.length) key = "irc:agentbot:test:echo:" ~ randomUUID().toString();
        return key;
    }
    string fixtureReceiptKey() { return receipts(); }
} else private string receipts() { return "irc:agentbot:human:echo"; }

/// Claim temporarily, never destructively pop: a crash during the RPC or an
/// uncertain acknowledgement can only repeat a proof, never an IRC write.
bool publishHumanEcho(RedisStorage redis) {
    auto db = redis.getDb();
    auto result = db.eval!string(q"LUA
local now = tonumber(redis.call('TIME')[1])
local first = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', now, 'LIMIT', 0, 1)
if not first[1] then return '' end
redis.call('ZADD', KEYS[1], now + 20, first[1])
return first[1]
LUA", [receipts()]);
    if (result.empty || !result.front.length) return false;
    const raw = result.front;
    auto ack = agentRpc("/human/echo", parseJsonString(raw));
    if (ack.type == Json.Type.object && ack["ok"] == Json(true)) db.zrem(receipts(), raw);
    return true;
}

void recoverHumanEchoes(RedisStorage redis) {
    if (!humanEnabled()) return;
    while (true) {
        bool more;
        try more = publishHumanEcho(redis);
        catch (Exception) { /* unavailable: keep the proof and let the lease expire */ }
        sleep(more ? 10.msecs : 2.seconds);
    }
}

void recordHumanEcho(RedisStorage redis, const ref HumanReference p, string msgid) {
    auto proof = Json(["operationId": Json(p.operationId), "networkId": Json(p.networkId), "epoch": Json(p.epoch),
        "account": Json(p.account), "channel": Json(p.channel), "msgid": Json(msgid), "textSha256": Json(p.textSha256)]);
    if (p.reply.length) proof["reply"] = Json(p.reply);
    // Never wait on an HTTP call or Redis in the IRC read loop.
    runTask({
        try {
            redis.getDb().request!long("ZADD", receipts(), "NX", "0", proof.toString());
        } catch (Exception) {
            // A receipt can still be recorded directly while Redis is down.
            try agentRpc("/human/echo", proof);
            catch (Exception) { /* the controller must retain unknown, not retry a send */ }
            return;
        }
        try publishHumanEcho(redis);
        catch (Exception) { /* durable journal owns reconciliation */ }
    });
}
