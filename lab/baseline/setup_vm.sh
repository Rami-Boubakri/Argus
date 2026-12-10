#!/usr/bin/env bash
# One-time preparation of the lab VM for the normal-only baseline (ARG-59, FR-LAB-02).
#
# Run it ON THE VM, as the normal lab user (it asks for sudo when needed):
#
#     bash setup_vm.sh
#
# It is safe to run again. It does four things:
#   1. checks that sshd, Apache and the auth log are there;
#   2. creates the unprivileged user "argus_normal" (no password, no sudo) that the
#      generator logs in as;
#   3. creates an SSH key pair for the generator and authorises it for that user only;
#   4. publishes a small harmless website under /baseline-site/ for the browsing part.
# Then it makes one test login and one test request, so you know the generator will work.
#
# Nothing here opens a port, changes the firewall or touches the SSH server configuration.

set -euo pipefail

SSH_USER="${SSH_USER:-argus_normal}"
SSH_KEY="${SSH_KEY:-$HOME/.ssh/argus_baseline_ed25519}"
WEB_ROOT="${WEB_ROOT:-/var/www/html/baseline-site}"
AUTH_LOG="${AUTH_LOG:-/var/log/auth.log}"
ACCESS_LOG="${ACCESS_LOG:-/var/log/apache2/access.log}"

say() { printf '%s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- 1. checks
say "[1/4] Checking the services"
for unit in ssh apache2; do
    systemctl is-active --quiet "$unit" || fail "service $unit is not running (sudo systemctl start $unit)"
done
[ -e "$AUTH_LOG" ] || fail "$AUTH_LOG not found. Install rsyslog: sudo apt install rsyslog"
[ -e "$ACCESS_LOG" ] || fail "$ACCESS_LOG not found. Is Apache logging to another folder?"

# ---------------------------------------------------------------- 2. user
say "[2/4] Creating the user $SSH_USER (no password, no sudo)"
if id "$SSH_USER" >/dev/null 2>&1; then
    say "      $SSH_USER already exists"
else
    sudo adduser --disabled-password --gecos "Argus baseline traffic" "$SSH_USER"
fi

# ---------------------------------------------------------------- 3. key
say "[3/4] Creating the SSH key $SSH_KEY"
mkdir -p "$(dirname "$SSH_KEY")"
chmod 700 "$(dirname "$SSH_KEY")"
if [ ! -f "$SSH_KEY" ]; then
    ssh-keygen -q -t ed25519 -N "" -C "argus-baseline" -f "$SSH_KEY"
fi
PUBLIC_KEY="$(cat "$SSH_KEY.pub")"
SSH_DIR="/home/$SSH_USER/.ssh"
sudo install -d -m 700 -o "$SSH_USER" -g "$SSH_USER" "$SSH_DIR"
if ! sudo grep -qxF "$PUBLIC_KEY" "$SSH_DIR/authorized_keys" 2>/dev/null; then
    printf '%s\n' "$PUBLIC_KEY" | sudo tee -a "$SSH_DIR/authorized_keys" >/dev/null
fi
sudo chown "$SSH_USER:$SSH_USER" "$SSH_DIR/authorized_keys"
sudo chmod 600 "$SSH_DIR/authorized_keys"

# ---------------------------------------------------------------- 4. website
say "[4/4] Publishing the test website in $WEB_ROOT"
sudo install -d -m 755 "$WEB_ROOT" "$WEB_ROOT/blog" "$WEB_ROOT/css" "$WEB_ROOT/js" "$WEB_ROOT/img"

# page FILE TITLE BODY: write one small HTML page. No page name contains a word that the
# Argus rules treat as sensitive (admin, config, backup, ...).
page() {
    local file="$1" title="$2" body="$3"
    sudo tee "$WEB_ROOT/$file" >/dev/null <<HTML
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>$title - Lab Notes</title>
<link rel="stylesheet" href="/baseline-site/css/site.css">
<script src="/baseline-site/js/app.js" defer></script>
</head>
<body>
<header><img src="/baseline-site/img/logo.svg" alt="Lab Notes" width="48" height="48">
<nav>
<a href="/baseline-site/index.html">Home</a>
<a href="/baseline-site/about.html">About</a>
<a href="/baseline-site/services.html">Services</a>
<a href="/baseline-site/pricing.html">Pricing</a>
<a href="/baseline-site/contact.html">Contact</a>
<a href="/baseline-site/blog/index.html">Blog</a>
</nav></header>
<main><h1>$title</h1>
$body
</main>
</body>
</html>
HTML
}

page index.html "Home" "<p>Welcome to Lab Notes, a small site used to produce ordinary web traffic.</p>"
page about.html "About" "<p>We write short notes about networks, logs and small systems.</p>"
page services.html "Services" "<ul><li>Training</li><li>Reviews</li><li>Workshops</li></ul>"
page pricing.html "Pricing" "<p>Three plans, billed monthly. Ask us for details.</p>"
page contact.html "Contact" "<p>Write to the team by e-mail. We answer within two days.</p>"
page blog/index.html "Blog" "<ul><li><a href=\"/baseline-site/blog/welcome.html\">Welcome</a></li><li><a href=\"/baseline-site/blog/release-notes.html\">Release notes</a></li><li><a href=\"/baseline-site/blog/faq.html\">FAQ</a></li></ul>"
page blog/welcome.html "Welcome" "<p>This is the first post of the blog.</p>"
page blog/release-notes.html "Release notes" "<p>Version 1.2 improves the search page and fixes small bugs.</p>"
page blog/faq.html "FAQ" "<p>Frequently asked questions, answered in plain words.</p>"

sudo tee "$WEB_ROOT/css/site.css" >/dev/null <<'CSS'
body { font-family: sans-serif; margin: 2rem auto; max-width: 42rem; }
nav a { margin-right: 1rem; }
CSS
sudo tee "$WEB_ROOT/js/app.js" >/dev/null <<'JS'
document.title = document.title + " ";
JS
sudo tee "$WEB_ROOT/img/logo.svg" >/dev/null <<'SVG'
<svg xmlns="http://www.w3.org/2000/svg" width="48" height="48"><circle cx="24" cy="24" r="20" fill="#2a6fb0"/></svg>
SVG
sudo chmod -R a+rX "$WEB_ROOT"

# ---------------------------------------------------------------- self test
say "Self test"
HOST_KEYS="$(mktemp)"
trap 'rm -f "$HOST_KEYS"' EXIT
reply="$(ssh -i "$SSH_KEY" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new \
    -o UserKnownHostsFile="$HOST_KEYS" -o ConnectTimeout=5 -o LogLevel=ERROR \
    "$SSH_USER@127.0.0.1" 'echo ssh-ok' || true)"
if [ "$reply" = "ssh-ok" ]; then
    say "      SSH key login as $SSH_USER: OK"
else
    fail "the key login as $SSH_USER failed. Check: sudo journalctl -u ssh -n 20"
fi
code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 \
    -A 'Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0' \
    http://127.0.0.1/baseline-site/index.html || true)"
[ "$code" = "200" ] || fail "http://127.0.0.1/baseline-site/index.html answered '$code', expected 200"
say "      GET /baseline-site/index.html: 200 OK"
say "Setup finished. These two test requests happened before any capture and are ignored."