#!/bin/sh
# Attacks three real login sites: Express, PHP, and one behind the proxy. Needs node, php and npm.
set -e; ROOT=$(cd "$(dirname "$0")/.." && pwd); W=$(mktemp -d); PIDS=""
trap 'kill $PIDS 2>/dev/null || true; rm -rf "$W" || true' EXIT
cd "$ROOT"; PORT=5100 node scripts/dev-server.js >"$W/dash.log" 2>&1 & PIDS="$PIDS $!"
sleep 1; new() { curl -s -XPOST localhost:5100/api/guard?a=create -H 'Content-Type: application/json' -d "{\"url\":\"http://localhost:$1\"}"; }
get() { node -pe "JSON.parse(process.argv[1])['$2']" "$1"; }
code() { curl -s -o /dev/null -w '%{http_code} ' "$@"; }
want() { [ "$2" = "$3" ] && echo "ok $1" || { echo "FAILED $1: got [$2] want [$3]"; exit 1; }; }
state() { curl -s "localhost:5100/api/guard?a=state&site=$1" -H "Authorization: Bearer $2"; }

A=$(new 5101); P=$(new 5102)
cd "$W"; npm init -y >/dev/null; npm i express@5 --silent >/dev/null; cp "$ROOT/public/sdk/netsentinel.mjs" .
cat > app.mjs <<J
import express from 'express'; import { netsentinel } from './netsentinel.mjs';
const app = express(); app.use(express.json());
if (process.env.S) app.use(netsentinel({ site: process.env.S, secret: process.env.K, endpoint: process.env.E }).express({ loginPath: '/login', usernameField: 'email' }));
app.post('/login', (q, r) => q.body.email === 'me@x.com' && q.body.password === 'right' ? r.json({ ok: 1 }) : r.status(401).json({}));
app.get('/', (q, r) => r.send('home')); app.listen(process.env.PORT);
J
PORT=5101 S=$(get "$A" id) K=$(get "$A" secret) E=http://localhost:5100/api/guard node app.mjs & PIDS="$PIDS $!"
cp "$ROOT/public/sdk/netsentinel.php.txt" netsentinel.php
cat > login.php <<J
<?php require 'netsentinel.php'; \$g = new NetSentinel(getenv('S'), getenv('K'), null, 'http://localhost:5100/api/guard');
\$g->check(\$_POST['email']); \$ok = \$_POST['email'] === 'me@x.com' && \$_POST['password'] === 'right'; \$g->report(\$_POST['email'], \$ok); http_response_code(\$ok ? 200 : 401);
J
S=$(get "$P" id) K=$(get "$P" secret) php -S 127.0.0.1:5102 >/dev/null 2>&1 & PIDS="$PIDS $!"
PORT=5103 node app.mjs & PIDS="$PIDS $!"; sleep 1
( cd "$ROOT" && exec node guard/proxy.js --target http://localhost:5103 --login /login --field email --port 5104 --dashboard 5105 --data "$W/px" --protect ) >"$W/px.log" 2>&1 & PIDS="$PIDS $!"; sleep 1

j() { code -XPOST "$1" -H 'Content-Type: application/json' -d "{\"email\":\"$2\",\"password\":\"$3\"}"; }
want "express: right password" "$(j localhost:5101/login me@x.com right)" "200 "
want "express: wrong password" "$(j localhost:5101/login me@x.com SECRETpw1)" "401 "
want "php: right then wrong" "$(code -d 'email=me@x.com&password=right' 127.0.0.1:5102/login.php; code -d 'email=me@x.com&password=no' 127.0.0.1:5102/login.php)" "200 401 "
sleep .5; D=$(state "$(get "$A" id)" "$(get "$A" dash)"); want "express: attempts reach the dashboard" "$(node -pe "const d=JSON.parse(process.argv[1]);d.counts.login+d.counts.fail+d.events[0].user" "$D")" "11m*@x.com"
case "$D$(cat "$W"/*.log)" in *SECRETpw1*) echo "FAILED password leaked"; exit 1;; *) echo "ok password never leaves the site";; esac
want "proxy: page passes" "$(curl -s localhost:5104/)" "home"
want "proxy: right password" "$(j localhost:5104/login me@x.com right)" "200 "
want "proxy: attack is stopped at try six" "$(for i in 1 2 3 4 5 6 7; do j localhost:5104/login boss@x.com bad$i; done)" "401 401 401 401 401 403 403 "
want "proxy: others still log in" "$(j localhost:5104/login me@x.com right)" "200 "
want "proxy: attack tool" "$(code -A sqlmap/1.8 localhost:5104/; code localhost:5104/)" "403 403 "
want "proxy: private dashboard" "$(grep -c 'localhost:5105/#protect/' "$W/px.log")" "1"
kill $(echo $PIDS | cut -d' ' -f1); sleep .3; want "express: login works when NetSentinel is down" "$(j localhost:5101/login me@x.com right)" "200 "
echo "integration passed"
