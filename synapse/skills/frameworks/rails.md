---
name: rails
description: "Rails Strong Params, ActiveRecord SQLi, Marshal/YAML, and ERB traversal. Use when Ruby on Rails apps appear."
---

# Ruby on Rails Security Testing

Security testing methodology for Ruby on Rails (`ActionController`, `ActiveRecord`, `ActiveStorage`, `ActionMailer`, `ActionCable`) applications. While Rails ships strong defaults (CSRF tokens, HTML escaping, Strong Parameters), real-world apps routinely introduce critical flaws through unpermitted `params.permit!`, raw SQL scope interpolation, dynamic `render params[:template]`, `send_data`/`send_file`, `Marshal.load`/`YAML.load`, and `constantize` RCE.

## Attack Surface Mapping

Search controllers, routes, initializers, models, and views structurally:

```bash
rg -n 'permit!|where\(|order\(|pluck\(|find_by_sql|send_file|render |constantize|classify|Marshal\.|YAML\.load|eval\(|system\(|html_safe|raw\(|skip_before_action' /workspace/<repo>
```

Inspect `config/routes.rb` alongside `config/initializers/` (`secret_key_base`, `session_store.rb`, `cors.rb`, `filter_parameter_logging.rb`).

## High-Impact Rails Vulnerabilities

### 1. Strong Parameters & Mass Assignment Bypass
- **`params.permit!` or `.to_unsafe_h`:** Disables whitelisting completely — inject privileged DB columns (`role: "admin"`, `admin: true`, `organization_id: 2`, `verified_at: ...`) directly on `POST`/`PATCH`.
- **Overly broad `permit(...)` lists:** Permitting nested associations (`user_attributes`, `organization_id`, `status`) or dynamic keys (`params.require(:user).permit(*allowed)` where `allowed` includes sensitive role/owner attributes).
- **Direct model construction outside controllers:** Sidekiq/ActiveJob workers or API webhooks passing raw parsed JSON payloads straight into `Model.create(payload)` or `record.update(payload)`.

### 2. ActiveRecord SQL Injection
Parameterized hashes (`User.where(email: params[:email])`) are safe, **unless**:
- **String Interpolation inside Query Methods:** `User.where("email = '#{params[:email]}'")`, `.joins(...)`, `.having(...)`, `.group(...)`, `.select(...)`, `.rewhere(...)`.
- **`order` / `reorder` / `pluck` with Unvalidated Symbols or Strings:**
  - `User.order(params[:sort])` — even in modern Rails where raw strings warn or block SQLi in *some* `order` cases, `Arel.sql(params[:sort])` or older versions allow `CASE WHEN (SELECT ...) THEN id ELSE email END` boolean blind extraction!
- **Hash Key Type Confusion in `where`:** Passing JSON `{"email": {"id": 1}}` or `{"token": [null, "a"]}` cleanly alters generated SQL `IN (NULL, 'a')` or joins nested association tables if JSON body params aren't coerced to strings (`params[:token].to_s`).

### 3. Dynamic Code Execution & Insecure Deserialization
- **Dynamic Constant/Method Dispatch:**
  - `params[:type].constantize.find(id)` or `send(params[:action_name])` -> instantiate arbitrary internal classes (`File`, `Kernel`, `ObjectSpace`) or invoke unintended methods (`__send__`, `eval`, `system`).
- **Unsafe `YAML.load` / `Marshal.load`:**
  - Pre-Psych-4 `YAML.load(user_input)` or explicit `YAML.unsafe_load` / `Marshal.load(Base64.decode64(...))` -> full RCE via standard Ruby ERB/Gem/Net gadget chains.
- **OS Command Injection:** `system("convert #{params[:file]}")`, backticks `` `git log #{branch}` ``, or `Open3.capture3` with string interpolation instead of multi-argument array invocation (`system("convert", safe_file)`).

### 4. Dynamic `render`, `send_file`, and ERB XSS/SSTI
- **`render params[:page]` / `render inline:` / `render file:`:**
  - `render inline: user_input` -> immediate ERB Server-Side Template Injection (`<%= 7*7 %>`, `<%= \`id\` %>` -> RCE).
  - `render params[:template]` or `render template:` -> arbitrary local file disclosure or layout rendering when unvalidated outside `formats`/`handlers` restrictions (note CVE patterns around unvalidated `params` hashes passed straight into `render`!).
- **`send_file(Rails.root.join("uploads", params[:name]))`:** Unchecked `..` segments or leading `/` allow arbitrary file read unless restricted cleanly via `File.realpath` containment.
- **`.html_safe` / `raw()` / `sanitize(..., tags: ...)`:** Bypasses Rails default ERB HTML escaping. Also check `link_to user_url` allowing `javascript:alert(1)` (`xss`).

### 5. Authentication, CSRF & Session Secrets
- **`skip_before_action :verify_authenticity_token`:** Leaving state-changing cookie-authenticated endpoints exposed to Cross-Site Request Forgery (`csrf`).
- **Hardcoded / Leaked `secret_key_base` (`config/secrets.yml`, `credentials.yml.enc`, env fallback):** Allows offline decryption and forgery of Rails `EncryptedCookieStore` / `SignedCookieStore` sessions (`rails` uses PBKDF2/SHA1 derived keys — if serialized with `Marshal` in legacy configs, known `secret_key_base` escalates immediately to cookie deserialization RCE!).
- **Open Redirect (`redirect_to params[:return_to]`):** `redirect_to` accepts external URLs unless `only_path: true` (and remember in Rails 7+ `allow_other_host: false` blocks external URLs by default *unless* developers pass `allow_other_host: true`!).
- **`Devise` / Password Reset / ActiveStorage:** Check `Devise` `confirmable`/`recoverable` token leakage in logs/JSON responses, and unsigned vs predictable `ActiveStorage` direct upload / disk proxy endpoints.

## Verification Playbook

1. Inspect `config/routes.rb` and map every route lacking authentication `before_action :authenticate_user!` or scoping queries via `current_user.records` rather than `Record.find(params[:id])`.
2. Send differential requests through Caido (`127.0.0.1:48080`) comparing JSON body types (`string` vs `nested object`/`array`), mass assignment extra fields, and cross-tenant ID swaps.
3. Capture baseline + exploit `request_id`s cleanly before reporting or patching sibling controllers.
