//! `keyden guide`: instructions for the agent itself.

pub(crate) const GUIDE: &str = "\
# Using Keyden

You are running inside a Keyden session. You can call production APIs, but you
do not hold their keys. Keyden adds the key on the way out and decides what each
call may do.

## Make a call

- `KEYDEN_SERVICES` lists the services you may use, separated by commas.
- `$KEYDEN_PROXY_URL/p/SERVICE` replaces the API's address. For example:

  curl \"$KEYDEN_PROXY_URL/p/stripe/v1/customers\"

- The OpenAI and Anthropic SDKs already point there, through OPENAI_BASE_URL and
  ANTHROPIC_BASE_URL. Others need the address in code: Stripe's SDKs, for
  example, take it as an option, and it is in STRIPE_API_BASE.
- `gh` and `git` work as usual if KEYDEN_SERVICES has a service for them. Push
  one branch at a time.
- Calls to an API's own address do not go through Keyden and fail, because there
  is no key.
- Do not look for a key. A value of `keyden-managed` is a placeholder, and any
  Authorization header you send is replaced.

## Know what is allowed

  keyden service list
  keyden check stripe POST /v1/refunds --body '{\"amount\": 500}'

`check` sends nothing. It exits 5 when the call would be denied.

## When a call is refused

- PERMISSION_DENIED: policy does not allow it. Tell the person what you needed
  and why. Do not retry or look for another way around it.
- APPROVAL_REQUIRED: a person has to approve this exact request. The call waits
  up to two minutes for them, so do not time out sooner. If it still returns
  this error, ask the person to run `keyden approvals`, then send exactly the
  same request again. It runs once. Changing anything in it needs a new approval.
";

pub(crate) fn run() -> anyhow::Result<()> {
    print!("{GUIDE}");
    Ok(())
}
