module agentbot_human_test;

version (AgentBotHumanTest):

import core.time : msecs;
import std.algorithm : canFind, startsWith;
import std.array : replace, split;
import std.conv : to;
import std.datetime.systime : Clock, unixTimeToStdTime;
import std.exception : enforce;
import std.file : mkdir, rmdirRecurse, tempDir;
import std.path : buildPath;
import std.process : environment, execute;
import std.stdio : writeln;
import std.uuid : randomUUID;
import vibe.core.core : runTask, runEventLoop, exitEventLoop, sleep;
import vibe.core.net : TCPConnection, listenTCP;
import vibe.data.json : Json, parseJsonString;
import vibe.http.server : HTTPServerRequest, HTTPServerResponse, listenHTTP;
import vibe.stream.operations : readAllUTF8, readLine;
import ircfiber.agentbot.human : HumanReference, bodyDigest, queueHuman;
import ircfiber.agentbot.rpc : agentCallbackSettings;
import ircfiber.engine.bootstrap : EngineContext;
import ircfiber.engine.consumer : dispatchHumanFixture;
import ircfiber.engine.event_channel : EngineEventChannel;
import ircfiber.engine.human : echoTag, publishHumanEcho, fixtureReceiptKey;
import ircfiber.irc.manager : ConnectionManager;
import ircfiber.models.network : NetworkConfig;
import ircfiber.redis.protocol : RedisKeys, IRCCommand;
import ircfiber.testing.isolated_db : isolatedTestRedis;

private string uuid() { return randomUUID().toString(); }
private long now() { return (Clock.currStdTime - unixTimeToStdTime(0)) / 10_000; }

private void cases() {
    auto redis = isolatedTestRedis("AgentBot human send");
    enforce(redis !is null, "Explicit isolated Redis required");
    scope(exit) redis.close();
    auto db = redis.getDb();
    auto owner = randomUUID();
    NetworkConfig cfg;
    cfg.id = randomUUID(); cfg.host = "irc.ircfiber.com"; cfg.port = 6697; cfg.nick = "Alice";
    const network = cfg.id.toString();
    const server = "agentbot-test-" ~ uuid();
    const queue = RedisKeys.cmd(server, network);
    const movement = RedisKeys.routingMove(network);
    enforce(db.request!long("HSETNX", RedisKeys.networkAssignments(), network, server) == 1, "Fixture ownership");
    string[] owned;
    scope(exit) {
        foreach (k; owned) db.del(k);
        db.hdel(RedisKeys.networkAssignments(), network);
        db.del(queue); db.del(movement); db.del(fixtureReceiptKey());
    }
    enum body = "AgentBot: 31.4 yes";
    auto initial = Json(["operationId": Json(uuid()), "userId": Json(owner.toString()), "networkId": Json(network),
        "epoch": Json(uuid()), "account": Json("Alice"), "accountId": Json("18446744073709551615"),
        "sessionId": Json("sensitive-session"), "channel": Json("#Room"), "kind": Json("answer"),
        "grantId": Json(uuid()), "grantRevision": Json(8), "expires": Json(now() + 29_000),
        "reply": Json("question-id"), "text": Json(body)]);
    HumanReference p;
    enforce(HumanReference.parse(initial, now(), true, p), "Valid exact message");
    foreach (text; ["yes\rQUIT", "yes\nOPER", "\x01ACTION yes\x01", "!MLS1:payload", "!pgp1:payload", " "]) {
        auto input = parseJsonString(initial.toString());
        input["text"] = Json(text);
        HumanReference bad;
        enforce(!HumanReference.parse(input, now(), true, bad), "Control or encrypted text admitted");
    }
    foreach (name, value; ["tags": Json("+reply=stolen"), "channel": Json("#Room,#other"), "reply": Json("x;+bot"),
            "kind": Json("raw"), "grantRevision": Json(0), "sessionId": Json(""), "accountId": Json(42),
            "epoch": Json("stale"), "operationId": Json("not-a-uuid"), "expires": Json(now() - 1)]) {
        auto input = parseJsonString(initial.toString());
        input[name] = value;
        HumanReference bad;
        enforce(!HumanReference.parse(input, now(), true, bad), "Unexpected admission: " ~ name);
    }
    auto ch = EngineEventChannel.create();
    scope(exit) ch.close();
    EngineContext ctx;
    ctx.redis = redis;
    ctx.localServer.serverId = server;
    ctx.connManager = new ConnectionManager(ch, redis, server);
    ctx.connManager.addNetwork(cfg, owner);
    auto client = ctx.connManager.getClient(cfg.id);
    string[] wire;
    auto ircd = listenTCP(0, (TCPConnection peer) {
        scope(exit) peer.close();
        try {
            while (!peer.empty) wire ~= (cast(const(char)[])peer.readLine()).idup;
        } catch (Exception) { /* test connection closed */ }
    }, "127.0.0.1");
    scope(exit) ircd.stopListening();
    client.humanFixture(ircd.bindAddress.port, p.epoch, p.account, p.channel);
    scope(exit) client.humanFixtureClose();
    enforce(client.humanReady(p), "Connected fixture not ready");

    const dir = buildPath(tempDir(), "agentbot-engine-" ~ uuid());
    mkdir(dir);
    scope(exit) rmdirRecurse(dir);
    string cert(string role) { return buildPath(dir, role ~ ".pem"); }
    string key(string role) { return buildPath(dir, role ~ ".key"); }
    foreach (role; ["engine", "controller"]) {
        auto minted = execute(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout", key(role), "-out", cert(role), "-days", "1", "-subj", "/CN=" ~ role,
            "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"]);
        enforce(minted.status == 0, "Cannot issue loopback identity");
    }
    enum env = "IRCFIBER_AGENTBOT_";
    environment[env ~ "BIND"] = "127.0.0.1";
    environment[env ~ "PORT"] = "0";
    environment[env ~ "CONTROLLER_CA"] = cert("engine");
    environment[env ~ "CERT"] = cert("controller");
    environment[env ~ "KEY"] = key("controller");
    int checks, echoes;
    string mode;
    Json received, echo;
    auto service = listenHTTP(agentCallbackSettings(), (HTTPServerRequest req, HTTPServerResponse res) {
        auto j = parseJsonString(req.bodyReader.readAllUTF8(false, 4096));
        if (req.requestURI == "/human/check") {
            checks++;
            received = j;
            if (mode == "move") db.hset(RedisKeys.networkAssignments(), network, "elsewhere");
            if (mode == "part") client.humanFixtureInput(":Alice!user@fixture PART #Room");
            res.writeJsonBody(Json(["ok": Json(mode != "revoked"), "text": Json(mode == "tamper" ? "other body" : body)]));
        } else if (req.requestURI == "/human/echo") {
            echoes++;
            echo = j;
            res.writeJsonBody(Json(["ok": Json(mode == "ack")]));
        } else res.statusCode = 404;
    });
    scope(exit) service.stopListening();
    environment[env ~ "CERT"] = cert("engine");
    environment[env ~ "KEY"] = key("engine");
    environment[env ~ "CA"] = cert("controller");
    environment[env ~ "URL"] = "https://127.0.0.1:" ~ service.bindAddresses[0].port.to!string;

    IRCCommand submit(HumanReference op) {
        const locator = uuid();
        owned ~= "irc:agentbot:human:payload:" ~ locator;
        owned ~= "irc:agentbot:human:op:" ~ op.operationId;
        enforce(queueHuman(db, server, locator, op, now()), "Queue failed");
        enforce(!queueHuman(db, server, uuid(), op, now()), "Operation replay queued");
        const raw = db.request!string("LPOP", queue);
        enforce(!raw.canFind(body) && !raw.canFind("sensitive-session") && !raw.canFind(op.operationId), "Leaked into command list");
        const payload = db.get!string("irc:agentbot:human:payload:" ~ locator);
        enforce(!payload.canFind(body) && !payload.canFind("sensitive-session") && payload.canFind(bodyDigest(body)), "Leaked into Redis");
        return IRCCommand.fromJson(parseJsonString(raw));
    }
    foreach (scenario; ["epoch", "account", "channel", "owner", "fence", "revoked", "tamper", "move"]) {
        mode = scenario;
        auto op = p;
        op.operationId = uuid();
        if (mode == "epoch") op.epoch = uuid();
        if (mode == "account") op.account = "Mallory";
        if (mode == "channel") op.channel = "#other";
        auto cmd = submit(op);
        auto changed = cmd;
        if (mode == "owner") changed.userId = uuid();
        if (mode == "fence") db.set(movement, uuid());
        dispatchHumanFixture(ctx, network, changed);
        if (mode == "fence") db.del(movement);
        if (mode == "move") db.hset(RedisKeys.networkAssignments(), network, server);
        dispatchHumanFixture(ctx, network, cmd);
    }
    enforce(checks == 3 && wire.length == 0 && echoes == 0, "Stale/revoked operation reached the wire or was checked twice");
    mode = "send";
    auto cmd = submit(p);
    dispatchHumanFixture(ctx, network, cmd);
    dispatchHumanFixture(ctx, network, cmd);
    foreach (_; 0 .. 100) { if (wire.length) break; sleep(5.msecs); }
    enforce(checks == 4 && received == p.check() && wire.length == 1 && echoes == 0, "Expected one pending write");
    const parts = wire[0].split(" PRIVMSG ");
    enforce(parts.length == 2 && parts[0].startsWith("@" ~ echoTag ~ "=") && parts[0].canFind(";+reply=question-id")
        && parts[1] == "#Room :" ~ body, "Wrong wire body or reply");
    const actualEcho = parts[0] ~ ";account=Alice;msgid=server-id :Alice!user@fixture PRIVMSG " ~ parts[1];
    foreach (bad; [actualEcho.replace("Alice!", "Mallory!"), actualEcho.replace("account=Alice", "account=other"),
            actualEcho.replace(";msgid=server-id", ""), actualEcho.replace(";account=", ";batch=history;account="),
            actualEcho.replace(";account=", ";msgid=duplicate;account="), actualEcho.replace("yes", "no"),
            actualEcho.replace("#Room", "#other"), actualEcho.replace("question-id", "stale")])
        client.humanFixtureInput(bad.replace("server-id", "forged-id"));
    client.humanFixtureInput(actualEcho);
    client.humanFixtureInput(actualEcho);
    foreach (_; 0 .. 100) { if (echoes) break; sleep(5.msecs); }
    enforce(echoes == 1 && echo["msgid"] == "server-id" && echo["operationId"] == p.operationId
        && echo["account"] == "Alice" && echo["reply"] == "question-id" && echo["textSha256"] == bodyDigest(body)
        && "text" !in echo, "Unverified, missing or duplicated self-echo");
    enforce(db.request!long("ZCARD", fixtureReceiptKey()) == 1, "No proof retained on negative acknowledgement");
    // Use the original member bytes, not a re-serialization of the HTTP
    // payload (JSON object field order is not significant).
    auto due = db.eval!long(q"LUA
local raw = redis.call('ZRANGE', KEYS[1], 0, 0)[1]
return redis.call('ZADD', KEYS[1], 'XX', 'CH', 0, raw)
LUA", [fixtureReceiptKey()]);
    enforce(!due.empty && due.front == 1, "Missing receipt lease");
    mode = "ack";
    enforce(publishHumanEcho(redis) && !publishHumanEcho(redis) && echoes == 2 && wire.length == 1,
        "Reconciliation must repeat only the receipt");
    mode = "part";
    p.operationId = uuid();
    dispatchHumanFixture(ctx, network, submit(p));
    enforce(checks == 5 && !client.humanReady(p) && wire.length == 1, "Lost membership while redeeming operation");
    writeln("agentbot-human: guarded Redis, mTLS, one-use admission, stale fences, socket and verified echo recovery PASS");
}

int main() {
    int status;
    runTask(() nothrow {
        try cases();
        catch (Throwable e) {
            status = 1;
            try writeln(e.toString()); catch (Throwable) {}
        }
        exitEventLoop();
    });
    runEventLoop();
    return status;
}
