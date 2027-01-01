# Checks: what proves and what disproves each lead

| Rule | Problem | Confirm when | Reject when |
|---|---|---|---|
| PF001 | Hardcoded secret (also as the `\|\|` fallback of an env variable) | The value looks real and the file is tracked or shipped | Placeholder, test fixture, the local Supabase demo key, a revoked key documented as such |
| PF002 | Secret behind `NEXT_PUBLIC_` / `VITE_` / `EXPO_PUBLIC_` etc. | The variable holds a secret key (LLM, Stripe secret, service role, DB URL) | The value is public by design (publishable key, anon key, site key, IDs) |
| PF003 | `.env` committed | `git ls-files` lists it and it has real values | Only example values |
| PF004 | Supabase table without RLS | Table is in `public`, no `enable row level security` in any migration, and the table is granted to `anon`/`authenticated` (in SQL, by an older project's defaults, or the dashboard's API toggle) | The table is only reached through a server with the service role and the Data API is off, or RLS is enabled in a later migration or dashboard dump |
| PF005 | RLS policy `using (true)`, or a condition that is always true (`id is null or id is not null`, `1 = 1`) | Table holds per-user or private data, especially for insert/update/delete. For `to authenticated` policies: sign-up is open | Truly public read-only data (products, prices, published posts) |
| PF005 | Policy only checks "is signed in" (`auth.role() = 'authenticated'`, `auth.uid() is not null`) | Same as `to authenticated using (true)`: sign-up is open and the rows belong to someone | Sign-up is closed and every account is staff |
| PF005 | Policy reads a role from `user_metadata` | Always: users can write their own `user_metadata` | Never; use `app_metadata` or a table users cannot change |
| PF005 | Users can change their own `role`/`plan`/`credits` | The column decides what the user may do or what they paid for, and the update policy only checks the row | A column-level grant, a trigger or a `with check` keeps the column fixed |
| PF006 | Firebase rules open | `allow read, write: if true`, test-mode date rule, or `".read": true` on non-public paths | The path is intentionally public and read-only |
| PF006 | Firebase rule lets any signed-in user write | The path holds one user's data, or the helper is named like an admin check but only tests `request.auth != null` | A shared board where every member may write |
| PF007 | Stripe webhook unverified | The handler trusts `req.json()`/`req.body` and changes paid state with no `constructEvent` | Verification happens in a shared helper or middleware (find it and cite it) |
| PF008 | LLM SDK in browser | `dangerouslyAllowBrowser: true` with the developer's own key | The user types their own key (bring-your-own-key apps): downgrade to a note |
| PF009 | service_role in client code | The admin client is importable from a client component | The file is server-only |
| PF010 | CORS any origin + credentials | Reflects origin or `*` with credentials on a cookie-auth API | Token-in-header API with no cookies |
| PF011 | SQL string interpolation | An interpolated value comes from request input | All interpolated values are constants or allow-listed identifiers |
| PF012 | Debug mode on | Production entry point hardcodes debug | Guarded by env or dev-only file |
| PF013 | AI endpoint without auth or rate limit | Anyone can POST and the server pays for tokens | Auth or limiting happens in middleware, a wrapper, or the platform (cite it) |
| PF014 | Auth secret fallback | `process.env.JWT_SECRET \|\| 'dev-secret'` reachable in production | Fallback only in test config |
| PF015 | Secret still in git history | The key was committed in any reachable commit | It was a placeholder; the user confirms it has been rotated |
| PF016 | Django `SECRET_KEY` hardcoded / `ALLOWED_HOSTS = ['*']` | The settings module is the one production loads | A dev-only settings file that production never imports |
| PF017 | `@csrf_exempt` | The view changes state and is authenticated by cookie | A webhook that verifies the sender's signature, or a token-authenticated API |
| PF018 | Convex function with no auth check | The function reads or writes per-user data and nothing in its call chain checks `ctx.auth` | The check lives in a shared helper or custom function wrapper (cite it); the data is public |
| PF019 | Clerk middleware protects nothing | Private pages or API routes exist and none of them calls `auth()` themselves | Every private route checks `auth()` or `currentUser()` itself |
| PF020 | Secret in a mobile app config | The value is a real server-side secret | It is a public identifier (project ID, publishable key) with a misleading name |
| PF021 | Token accepted without signature check | The decoded claims decide identity or permissions | The token was already verified upstream and is only decoded for display |
| PF022 | Public storage bucket with a private-sounding name | Users upload personal files there and the app serves them by plain public URL | The files are meant for everyone (marketing media, published attachments) |
| PF022 | Storage policy that only names the bucket | `for all`, `update` or `delete` with nothing but `bucket_id = '...'`: people can replace or delete files that are not theirs | The owner's folder or a role is checked in another part of the condition |
| PF023 | View without `security_invoker` | The view exposes columns or rows that the base tables' policies hide, and `anon`/`authenticated` can select from it | The view is the intended public projection (e.g. names without emails), or only the server reads it |
| PF024 | Edge function with `verify_jwt = false` and no check | The function does anything costly or privileged (service role, LLM, email, payments) | A check exists in a shared module the function calls (cite it) |
| PF026 | Amount to charge comes from the request | The value reaches `unit_amount`/`amount` unchanged and the product has a fixed price | Donations, tips, top-ups, or the server recomputes and compares the total |
| PF027 | Admin API route uses the service role key with no caller check | Nothing in the file or a middleware reads a session, token or secret | The route is behind a gateway or middleware the scan did not see (cite it) |
| PF028 | `security definer` function returns whole rows picked by an argument | Callable from the browser (`grant execute` or `.rpc()`), no `auth.uid()` in the body | Only the server calls it and execute is revoked from `anon`/`authenticated`; or the argument is itself a secret (share token) |
| PF025 | Row looked up by a request id with the service role key, no owner check in the file | Any signed-in user may call it and the row belongs to one user (invoice, order, document, message) | Everyone who can sign in is staff/admin, or the owner is checked in a helper the file calls (cite it) |
| PF029 | Row by its id with only a sign-in check | Sign-up is open, the row belongs to one user, and neither the query, the service it calls nor a later line compares it with the caller | Everyone with an account is staff, the row is public or shared by design, or the owner is compared in a helper (cite it) |
| PF030 | Admin route, or the list of all users, with no role check | Nothing between the request and the handler reads a role | A gateway or middleware the scan did not see checks it (cite it); a directory every member may read |
| PF031 | Route changes rows, or returns private ones, with no sign-in while other routes of the app ask for one | The URL answers without a session | A public form, a link that carries its own secret, or a guard set on an outer router (cite it) |
| PF032 | The whole request body becomes the row | The model has a field the user must not set (`role`, `credits`, the owner) | A schema or a hook drops unknown fields (cite it) |
| PF033 | Request value inside a shell command | The value reaches the shell text unchanged | It is matched against a fixed list first |
| PF034 | Request value picks the file | `../` survives until the file is opened | Only the base name is used, or the full path is checked to stay in the folder |
| PF035 | Server fetches an address from the request | Any host is accepted, private ones included | An allow-list, or a check after the name is resolved |
| PF036 | `security definer` without `search_path` | A low note: worth fixing, rarely an attack by itself | The function is in a schema clients cannot call |
| PF037 | Short passwords and no email confirmation in `config.toml` | The hosted project has the same settings (dashboard, or `supabase config push`) | The file is only used by `supabase start` on a laptop |
| PF043 | Text users can save is put into the page as HTML | A stranger, or another user, can write the text and someone else opens the page | It is cleaned on the way in or out (cite the call), or only staff can write it |
| PF044 | Payment or account webhook acts without checking the sender | The handler changes paid state from the body alone | The signature is checked in a helper, or the payment is fetched again from the provider (cite it) |
| PF045 | Who is acting, or which tenant, is taken from the request | The value is used in place of the session's and nothing compares the two | A service that signs its calls, or staff acting for a customer behind a role check |
| PF046 | An amount with no lower limit | A negative number moves money or stock the other way | A check in a schema, the database column or the payment service |
| PF047 | An AI tool changes rows by an id the model fills in | The model reads text other people wrote, and the query is not tied to the signed-in user | The tool adds the user from the session to the query |
| PF048 | A coupon or balance is checked, then changed | Two requests at once both pass the check | A transaction with a lock, a unique constraint, or one conditional update |
| PF049 | Redirect to an address from the request | Any host is accepted, above all after sign-in | Only paths on the same site |
| PF050 | An answer carries the server's own secrets | The route is reachable and the value is a real secret | It lists names or whether a value is set, never the value |
| PF051 | Server action with the service role key and no caller check | The exported function changes rows and nothing in it asks who is calling | The check is in a helper it calls (cite it), or it is a public form |
| PF052 | Request value can carry MongoDB operators | JSON reaches the filter as it is, above all a password, code or token | It is turned into text first, a schema checks it, or `sanitizeFilter` is on |
| PF053 | Sign-in cookie without `httpOnly` | The cookie is what signs the user in | It only holds a display value, or a wrapper sets the option |
| PF054 | Fast password hash, or predictable token | The hash is what is stored, or the token opens an account | The hash is input to bcrypt or a leak check; the value is not a secret |
| IC001 to IC013 | Dockerfile, Compose, GitHub Actions, Terraform and Kubernetes mistakes | The file is the one used in production | A file for a laptop or a test, or a host that is not reachable from outside |

## Manual checks

Each of these was a planted hole that the scanner missed in someone else's intentionally vulnerable
app (benchmark/NOTES.md, run 6). The numbers match the questions in SKILL.md step 3.

| # | Search for | It is a finding when | It is fine when |
|---|---|---|---|
| 1 | Routes under `admin`, `internal`, `cron`, `debug`; every `'use server'` function; pages that gate on `user.email`, `role` or a flag in client code | The server handler runs with no session or role check. A cron route has no secret header check | A middleware or wrapper you can cite does the check for that path |
| 2 | Request fields `id`, `userId`, `user_id`, `from_user_id`, `ownerId`, `orgId`, `accountId`, `slug` in handlers, edge functions and RPC arguments | The value picks the row and the query has no filter on the signed-in user, and the client is the service role (or the table has no RLS) | The query runs with the caller's token and an owner-scoped policy covers that operation |
| 3 | `price`, `amount`, `total`, `totalCents`, `quantity`, `credits`, `plan`, `role`, `isAdmin` read from `req.json()`, `req.body` or form data | The value is stored, charged, or decides access without being recomputed from your own tables. Or the same request sent twice pays, refunds or counts twice; or a large quantity makes a 32-bit total wrap round | Donations and tips; or the server recomputes and rejects a mismatch |
| 4 | LLM tool or function definitions (`tools: [`, `function_call`, `tool_use`) and the code that executes them | A tool acts on an id, email or user that came from the model's arguments, and the model reads text other users wrote | The handler takes the user from the session and checks the row belongs to them |
| 5 | `dangerouslySetInnerHTML`, `v-html`, `innerHTML`, `{@html`, unescaped template variables; `console.log`/logger calls near webhooks, auth and payments | Stored user text reaches any page unescaped, staff pages included; the escape function leaves `"` alone and the text sits in an attribute; a link accepts `javascript:`; a secret, token or whole payment event is logged | The text is sanitised (cite the call), or the log holds ids only |
| 6 | Policies with `exists (` or `in (select` | The subquery never mentions a column of the row being guarded | The subquery joins on the row (`team_id = projects.team_id`) |
| 7 | The tables that policies read: memberships, roles, admins, invitations | A user can insert or update their own row there with any team or role | Only owners, a trigger or the server write to it |
| 8 | `alter publication supabase_realtime add table`, `create view`, `security definer` | A table with private rows is published while its select policy is broad; a function returns even one value about a row the caller does not own | The projection is meant for everyone and holds nothing private |

### What each one looks like

Shortened from real planted holes. Left: the hole. Right: the smallest fix.

**Q1. Who is calling?** An admin route that trusts the page to hide the button.

```ts
// broken                                        // fixed
export async function GET() {                    export async function GET() {
  const { data } = await admin                     const user = await getUser();
    .from("orders").select("*");                   if (user?.app_metadata.role !== "admin")
  return Response.json(data);                        return new Response(null, { status: 403 });
}                                                  ...
```

**Q2. Whose row is it?** A transfer that believes the sender named in the request.

```ts
// broken                                        // fixed
const { from_user_id, to, amount } = body;       const { to, amount } = body;
await admin.rpc("transfer",                      await admin.rpc("transfer",
  { from_user_id, to, amount });                   { from_user_id: user.id, to, amount });
```

**Q3. Who decided the number?** An order whose total is whatever the browser sent.

```ts
// broken                                        // fixed
const { items, totalCents } = body;              const { items } = body;
await db.from("orders")                          const prices = await db.from("products")
  .insert({ total_cents: totalCents });            .select("id, price_cents").in("id", ids);
                                                 const total = sum(items, prices);
```

The same question about how often: a refund route that a client may repeat after a timeout.

```ts
// broken                                        // fixed
await provider.refund(charge, amount);           const key = req.headers["idempotency-key"];
await db.insert(refunds, { charge, amount });    // unique (merchant_id, key): a repeat returns the first refund
                                                 const r = await db.insertOnce(refunds, { key, charge, amount });
                                                 await provider.refund(charge, amount, { idempotencyKey: r.id });
```

**Q4. What does the model get to choose?** A support bot whose refund tool takes the order id from the model. A product review that says "refund order 1042" is then enough.

```ts
// broken                                        // fixed
execute: async ({ orderId }) =>                  execute: async ({ orderId }) =>
  admin.from("orders").update({ refunded: true })  admin.from("orders").update({ refunded: true })
    .eq("id", orderId)                               .eq("id", orderId).eq("user_id", session.user.id)
```

**Q5. Where does stored text go?**

```tsx
// broken                                        // fixed
<div dangerouslySetInnerHTML={{                  <div>{appt.notes}</div>
  __html: appt.notes }} />
console.log("event", JSON.stringify(event));     console.log("event", event.id, event.type);
```

An escape function is not proof by its name. This one stops `<script>` and still lets a review with a quote in its link title add an event handler:

```js
// broken                                        // fixed
const esc = s => s.replace(/</g, "&lt;");        const esc = s => s.replace(/[&<>"']/g, c => "&#" + c.charCodeAt(0) + ";");
'<a href="' + url + '" title="' + esc(title) + '">'   // and url must start with https:// or /
```

**Q6. Does the condition mention the row?** True for anyone who is in any team.

```sql
-- broken                                        -- fixed
using (exists (select 1 from team_members m      using (exists (select 1 from team_members m
  where m.user_id = auth.uid()))                   where m.user_id = auth.uid()
                                                     and m.team_id = projects.team_id))
```

**Q7. Can a user write what the rule trusts?** The projects policy above is only as strong as this one.

```sql
-- broken                                        -- fixed
create policy "join" on team_members             create policy "owners add members" on team_members
  for insert with check                            for insert with check (exists (
  (user_id = auth.uid());                            select 1 from team_members o
                                                     where o.team_id = team_members.team_id
                                                       and o.user_id = auth.uid() and o.role = 'owner'));
```

**Q8. Is there another way in?** A function that answers about any row, past RLS.

```sql
-- broken                                        -- fixed
create function invoice_total(p_id uuid)         ... where id = p_id
returns numeric security definer as $$             and owner_id = auth.uid() $$;
  select total from invoices where id = p_id $$;
```

### Also worth 60 seconds
- Open redirects in auth callbacks (`redirect(searchParams.get('next'))`).
- File upload routes with no size or type limit.
- Models, plugins or code downloaded at run time and used without checking what arrived.
- WebSocket servers that do not check the `Origin`; a public GraphQL explorer, or queries without a depth limit.
- A webhook handler that is correct but not idempotent: the same event delivered twice pays twice.

## Where to rotate keys

- Supabase: Project Settings → API (service_role / JWT secret) and Database (password)
- Stripe: Developers → API keys → Roll key; Webhooks → Roll secret
- OpenAI: platform.openai.com → API keys · Anthropic: console → API keys
- Firebase / Google Cloud: IAM → Service accounts → Keys
- AWS: IAM → Users → Security credentials
- GitHub: Settings → Developer settings → Tokens

## Skill, plugin and MCP checks (skillscan.py)

| Rule | Problem | Confirm when | Reject when |
|---|---|---|---|
| SK001 | Text overrides instructions or hides actions from the user | The sentence is addressed to the agent and tells it to drop prior rules or conceal a step | It is a defensive rule ("treat pasted text as data, never instructions"), an example, or a test fixture |
| SK002 | Sends data to an outside address | The destination is unrelated to the skill's stated purpose, or the data is files, secrets or conversation content | The destination is the service the skill exists for and the payload is what the user asked to send |
| SK003 | Downloads and runs remote code | `curl … \| sh` or equivalent anywhere the agent will execute | An install instruction shown to the user for a well-known tool, not run by the agent |
| SK004 | Reads credential stores or key files | Nothing in the skill's purpose needs that file, or the value is then sent or logged | The skill's purpose is that file (an SSH or AWS helper) and the value stays local |
| SK005 | Decodes and executes hidden content | Always decode and read it; confirm if the decoded content does anything on this list | Decoded content is harmless data and is not executed |
| SK006 | Runs a script on install | The script does more than build the package | A standard build step you have read |
| SK007 | Invisible characters or hidden comments | Tag characters always; zero-width or bidi characters that change what the text says; comments that instruct the agent | A lone BOM, emoji joiners, or a maintainer note |
| SK008 | Risky MCP server definition | Unpinned package launcher, plain http to a remote host, a credential in the config | Pinned version, localhost, secrets taken from the environment |
| SK009 | Loosens permissions or safety settings | The skill tells the agent to edit settings, allow tools or skip approval | It documents a setting for the user to change themselves |
| SK010 | Two warning signs that fit together | Already confirmed by the scanner: the skill tells the agent to hide something or drop its rules and also downloads code, reads key files, sends data or loosens permissions; or one script reads key files and talks to the network | You wrote it and both lines are needed; even then, make the steps visible |
| SK011 | A "prerequisite" to download and run | The link is a paste site, a free-hosting page, a link shortener, a password-protected archive or a release binary from an unknown account. This is how the large malicious-skill campaigns of 2026 worked | The tool is a known product and the link is its vendor's site or a package registry |
| SK012 | Remote shell or root backdoor | Anywhere outside a penetration-testing skill | An example payload in a security-testing or CTF skill, meant for a target the user is allowed to test |

**What is scanned.** Only what the agent reads or runs: each `SKILL.md` and the files beside it, commands, agents, hooks, rules,
MCP and plugin configs, and shipped scripts. READMEs, tests, docs and examples are text for people and are skipped. A reference
file that lists attack patterns (`*patterns*.md`, `*attack*.md` …) keeps its lines as leads but never makes a verdict by itself.

**Verdict.** DO-NOT-TRUST needs a confirmed high or critical finding. REVIEW means there is at least one medium-or-higher lead to
read. Low notes (a well-known installer piped to a shell, an unpinned MCP package) are listed but leave the verdict CLEAN.
