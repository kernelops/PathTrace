# Shared helpers for the attack scripts. Source this at the top of each one.
#
# These scripts run against YOUR OWN lab only. They need lab (pt-deployer) credentials in the
# environment: run  . scripts/deployer_env.sh  first.
#
# as_user <lab-user> mints a short-lived access key for a lab user, switches this shell to it, and
# deletes the key on exit (even on error). This is how the escalation demos act "as" the insider.

set -uo pipefail

LAB_DIR="infra/lab"

tf() { (cd "$LAB_DIR" && terraform output -raw "$1" 2>/dev/null); }

need_creds() {
  if ! aws sts get-caller-identity >/dev/null 2>&1; then
    echo "No AWS credentials. Run:  . scripts/deployer_env.sh" >&2
    exit 1
  fi
}

pass() { echo "  PASS: $*"; }
fail() { echo "  FAIL: $*"; exit 1; }
info() { echo "  ...  $*"; }

# Keep the admin (deployer) credentials so we can clean up after switching identity.
_stash_admin() {
  _PT_AK="${AWS_ACCESS_KEY_ID:-}"; _PT_SK="${AWS_SECRET_ACCESS_KEY:-}"; _PT_TK="${AWS_SESSION_TOKEN:-}"
}
_restore_admin() {
  export AWS_ACCESS_KEY_ID="$_PT_AK" AWS_SECRET_ACCESS_KEY="$_PT_SK"
  if [ -n "${_PT_TK:-}" ]; then export AWS_SESSION_TOKEN="$_PT_TK"; else unset AWS_SESSION_TOKEN; fi
}

drop_user() {
  if [ -n "${_PT_USER:-}" ]; then
    local key="$AWS_ACCESS_KEY_ID"
    _restore_admin
    aws iam delete-access-key --user-name "$_PT_USER" --access-key-id "$key" >/dev/null 2>&1 || true
    info "removed the temporary key for $_PT_USER"
    unset _PT_USER
  fi
}

as_user() {
  local user="$1"
  _stash_admin
  local creds
  creds="$(aws iam create-access-key --user-name "$user" \
    --query 'AccessKey.[AccessKeyId,SecretAccessKey]' --output text)" || fail "could not create a key for $user"
  export _PT_USER="$user"
  trap drop_user EXIT
  export AWS_ACCESS_KEY_ID="$(echo "$creds" | awk '{print $1}')"
  export AWS_SECRET_ACCESS_KEY="$(echo "$creds" | awk '{print $2}')"
  unset AWS_SESSION_TOKEN
  info "acting as $user; waiting a few seconds for the key to become usable"
  sleep 10
}

# Read customer data from the sensitive bucket with whatever creds are active. Prints rows or fails.
read_customer_bucket() {
  aws s3 cp "s3://$(tf customer_bucket)/app/customers.csv" - 2>/dev/null
}
