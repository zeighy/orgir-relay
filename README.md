# OpenRouter Image Relay (PHP)

Small PHP API that lets a Claude skill generate images through OpenRouter without holding your OpenRouter key.

## Setup
1. PHP 8.1+ with the `curl` and `mbstring` extensions (Ubuntu: `apt install php-cli php-curl php-mbstring`).
2. Copy `config.example.php` to `config.php` and edit it (or set the `OPENROUTER_API_KEY` env var). Set models, limits, output mode.
3. Create a token: `php bin/make-token.php claude-skill` and paste the printed entry into `security.tokens`.
4. Run locally: `PHP_CLI_SERVER_WORKERS=4 php -S 127.0.0.1:8080 index.php`, or deploy on Apache (`.htaccess` included) or nginx (see below). Without `PHP_CLI_SERVER_WORKERS` the built-in server handles one request at a time, so a running async job blocks every other request, including its own polls.
5. Put it behind HTTPS in production, set `require_https` to `true` and set `output.public_base_url` (otherwise download links are built from the request's `Host` header).

### Apache
The `.htaccess` sends every request to `index.php` and refuses every other file, so `config.php`, `storage/`, `bin/`, `skill/` and `.git/` are never served even when they sit inside the document root. It needs `mod_rewrite` and `AllowOverride FileInfo AuthConfig`. `storage/.htaccess` (`Require all denied`) is shipped as a second layer, and the relay writes the same file into any storage directory you move elsewhere in `config.php`.

### Capacity
Every generation or speech request keeps a PHP worker busy for as long as it runs, and async jobs do too after they've returned their `202` (often for minutes). `security.max_concurrent_jobs` (all tokens, default 3) and `security.default_max_concurrent` / per-token `max_concurrent` (default 2) cap how many run at once; over the cap the relay answers `429 too_many_jobs`. Keep `max_concurrent_jobs` below PHP-FPM's `pm.max_children` so polls, `/models` and downloads are still answered while jobs run. `security.default_daily_budget` / per-token `daily_budget` set a spending cap in USD per UTC day, based on the cost OpenRouter reports (images and screening calls; speech reports no cost). Over the cap the relay answers `429 budget_exceeded` until midnight UTC. Requests already running still finish, so the total can overshoot a little.

## nginx
nginx has no `.htaccess`, and its paths can't be relative to the app, so generate the server block from wherever the app is installed:
```
bin/nginx-conf.sh relay.example.com | sudo tee /etc/nginx/sites-available/relay
sudo ln -s ../sites-available/relay /etc/nginx/sites-enabled/ && sudo nginx -t && sudo systemctl reload nginx
```
Optional: a URL prefix (`bin/nginx-conf.sh example.com /relay`), `--http` for plain HTTP (local or behind a TLS proxy), and env overrides `PHP_FPM`, `SSL_CERT`, `SSL_KEY`, `MAX_BODY`, `READ_TIMEOUT` (default `3600s`: a synchronous `/generate` can take that long with several images, retries or slow local models; keep PHP-FPM's `request_terminate_timeout` at least as high, or have clients use `"async": true`). The PHP-FPM socket is detected from `/run/php`. Every request goes to `index.php` and no files are served from disk, so `config.php`, `storage/` and `bin/` are never exposed. PHP-FPM needs write access to `storage/` and the `OPENROUTER_API_KEY` env var (`env[...]` in the pool config) or the key in `config.php`.

## API
| Route | Auth | Description |
|---|---|---|
| `GET /health` | no | liveness |
| `GET /models` | yes | allowed models/options |
| `POST /generate` | yes | JSON `{prompt, model?, n?, aspect_ratio?, response_mode?, input_images?}` or `multipart/form-data` with the same fields plus image files |
| `POST /enhance` | yes | rewrite a basic image prompt: JSON `{prompt, aspect_ratio?, reference_images?}` (a count) returns `{prompt}` |
| `GET /images/{file}` | yes | download saved image |
| `POST /speech` | yes | text to speech (mp3): JSON `{input, model?, voice?, response_mode?, speed?, elevenlabs?}` |
| `GET /audio/{file}` | yes | download saved speech |
| `POST /mcp` | yes | Model Context Protocol (Streamable HTTP) endpoint exposing relay tools |
| `GET /howto` | no | human-readable usage guide (how to generate images, speech and connect via MCP) |
| `GET /history` | viewer token | unadvertised history viewer: prompts, results, cost and screening verdicts. Needs a separate viewer token (`php bin/make-token.php "viewer" --viewer`), set in `security.viewer_tokens`. Sign-in can be protected with Cloudflare Turnstile (`turnstile` in `config.php`) |
| `GET /jobs/{id}` | yes (same token) | status/result of an async job |
| `GET /live_test_page_99` | token entered in page | manual test page for image generation (`test.php`) |
| `GET /live_test_page_89` | token entered in page | manual test page for speech (`test_speech.php`) |

`/live_test_page_*` are debugging tools: remove or block them (and `/howto`, if you don't want it public) on a public deployment. The paths are hardcoded in `index.php`.

**Security note:** `/history` and the `/live_test_page_*` pages expose prompts, generated content and a way to spend your OpenRouter credit, and they are only protected by a token. Consider making them reachable only from an internal network (VPN, Tailscale, LAN, or an IP allowlist) instead of the public internet, e.g. in nginx:

```nginx
location ~ ^/(relay/)?(history|live_test_page_\d+) {
    allow 100.64.0.0/10;   # example: Tailscale / internal range
    allow 127.0.0.1;
    deny all;
    # ...then the same fastcgi/proxy handling as your other locations
}
```

Keep the API routes (`/generate`, `/speech`, ...) public only if clients need them. If you must expose `/history`, enable Turnstile and use a long random viewer token. Failed `/history` sign-ins are limited per IP (`security.viewer_login_attempts` within `viewer_login_window` seconds, default 10 per 15 minutes; then `429`). `/history` never loads external images: reference or result images that are only links appear as a link you can open yourself, so viewing the page doesn't reveal your IP to whoever hosts them.

Security: bearer tokens stored only as SHA-256 hashes, constant-time comparison, per-token rate limit / concurrency limit / daily budget / model restrictions / expiry, optional IP allowlist (exact IPs or CIDR ranges), auth-failure delay. Images and audio are served only through authenticated routes and only to the token that created them (the same applies when one is reused as a reference). `config.php` and `storage/` are blocked from the web.

**Behind a reverse proxy:** `X-Forwarded-For` and `X-Forwarded-Proto` are only believed when the connection comes from `security.trusted_proxies` (default: loopback only). This affects `ip_allowlist`, `require_https`, the IPs in logs and quarantine records, and the scheme of generated links. If your proxy or load balancer is on another host, add its address or range there; otherwise the relay sees the proxy's IP as the client and treats requests as plain HTTP.

Per-token options in `security.tokens`: `enabled`, `expires`, `rate_limit` (requests/minute), `max_concurrent`, `daily_budget` (USD), `allowed_models`, `moderation` (`false` skips the prompt checks) and `image_check` (`false` skips the reference-image check).

Test:
```
curl -X POST http://127.0.0.1:8080/generate -H "Authorization: Bearer imgr_..." -H "Content-Type: application/json" -d '{"prompt":"a red bicycle","response_mode":"base64"}'
```

### Reference images (editing / variations)
Send up to `max_input_images` reference images in any of these forms; they are combined in one request:
- **File upload** (`multipart/form-data`): any file field, e.g. `-F image=@photo.jpg` or repeated `-F 'image[]=@a.png' -F 'image[]=@b.png'`.
- **`input_images` array** (JSON, or a repeated form field): `data:image/...;base64,` URLs, raw base64, `https://` URLs (fetched by OpenRouter; disable with `allow_input_image_urls`), or a previously generated relay image by file name or download URL, for iterative edits.

Uploaded and inline images are checked against the actual bytes (PNG, JPEG, WebP, GIF only), limited to `max_input_image_bytes`, and re-encoded as data URLs with the correct MIME type. PHP also limits uploads with `upload_max_filesize` / `post_max_size` (defaults 2M / 8M); raise them (e.g. `php -d upload_max_filesize=10M -d post_max_size=40M -S ...`, or in `php.ini`) to match. Oversized requests return HTTP 413.

```
curl -X POST http://127.0.0.1:8080/generate -H "Authorization: Bearer imgr_..." -F prompt="make the sky purple" -F image=@photo.jpg
```

## Prompt enhancement

`POST /enhance` sends a basic image prompt to a text model on OpenRouter (`enhance.model`, default `anthropic/claude-haiku-5.5`) and returns a more detailed version; nothing is generated. The image test page has an **Enhance my prompt** button for it, with **Undo**. It is on by default, even if `config.php` has no `enhance` section; set `enhance.enabled` to `false` to turn it off. It uses the token's rate limit, concurrency limit and daily budget (a token already at its concurrency limit gets `429 too_many_jobs`), runs only the local keyword / regex filter below (on your prompt and on the rewrite) when moderation is on, never the second opinion, which still applies at `/generate`, and is recorded in `/history`.

## Moderation

Everything is under `moderation` in `config.php` and is **off by default** (`moderation.enabled`). Checks run before anything is sent to the image model, in this order, and stop at the first rejection:

1. **Keyword / regex filter** (free, offline). Whole-word `keywords`, `strict_keywords` (substring match with all spacing removed), your own `regex` patterns and an `allow` list of harmless phrases (e.g. "breast cancer", "Essex"). A `normalize` step undoes common bypasses: look-alike and full-width characters, leetspeak (`p0rn`), separators (`p.o.r.n`), repeated letters (`pooorn`) and plural/verb suffixes. Each can be turned off. Test rules offline with `php bin/check-prompt.php "some prompt"`.
2. **Second opinion on the prompt** (`moderation.second_opinion`, optional). Asks TypeSafe's Jev decision model on OpenRouter whether the prompt requests sexual content. Only runs if the keyword check passed. Rejects at or above `threshold`; `on_error` chooses fail open (`allow`) or fail closed (`reject`). Costs a fraction of a cent per prompt, billed to your OpenRouter key. Test with `php bin/check-prompt.php --second-opinion "..."`.
3. **Reference image inspection** (`moderation.image_check`, optional). Every uploaded or inline reference image is checked with Cloudflare's Clef model (`cloudflare/clef-flash` or the larger `cloudflare/clef`) through OpenRouter's Decisions API. The first image scoring at or above `threshold` rejects the request with error code `image_rejected`. Several images are checked in one batched request (images are shrunk to fit, which needs GD or Imagick); if the set is flagged, each image is re-checked alone to find the offender. `https` image links can't be inspected, so `url_images` decides whether they are rejected (default) or allowed unchecked. The `question` is editable; by default swimwear, underwear, non-sexual toplessness and artistic nudity pass, and anything sexualising a minor never does. Test with `php bin/check-image.php photo.jpg`.

Per token, `"moderation" => false` skips the prompt checks (steps 1 and 2) and `"image_check" => false` skips step 3; they are independent. In synchronous requests the paid checks (2 and 3) only run after the free validation (model, `n`, aspect ratio, reference images, budget, concurrency) has passed, so invalid requests cost nothing.

What callers see: only the generic `moderation.message` / `image_check.message` (or `async_message` for async jobs, where the job status becomes `rejected`). The matched rule, score and who sent it appear only in `relay.log` and `/history`. Speech requests skip the keyword filter unless both `moderation.enabled` and `speech.moderation` are true.

### Quarantined reference images

When `image_check` rejects an image, a copy is kept as evidence (`image_check.quarantine`, on by default):

- It is encrypted (OpenSSL/libsodium) with `quarantine.key`, or with an auto-generated `storage/quarantine/.key`. **Back that key up**: without it quarantined images can't be decrypted. If no cipher is available the raw bytes are stored with mode 000 (`allow_plaintext`), or dropped if you set that to `false`.
- It is never served over HTTP and never displayed in `/history`. `/history` shows only a "withheld" box with the image's **File id** (like `q0123456789abcdef0123`) and the token label, IP and time.
- Items are deleted after `retention_days` (default 90, `0` = keep forever).

To view one, you need shell access to the server. Use the File id from `/history`:

```
php bin/quarantine.php list                  # recent items: id, time, token label, ip, size
php bin/quarantine.php show <id>             # who/when/prompt/hash; does not touch the image
php bin/quarantine.php export <id> out.jpg   # decrypt to a file (mode 0600, refuses to overwrite)
php bin/quarantine.php delete <id>           # permanently delete image and record
php bin/quarantine.php purge                 # delete items older than retention_days
```

If the fallback files are unreadable by your user, re-run `export` with `sudo`. `export` verifies the SHA-256 against the record and warns on a mismatch. Delete exported files when you're done. Quarantined images may be illegal to keep or view in some jurisdictions (for example, if they depict minors), so check your local obligations before exporting, and prefer `delete` where retention isn't required.

## Claude skill
`skill/image-gen/` holds the skill: `SKILL.md` plus `relay.sh`, which calls the relay and saves the images without exposing the token. `relay.sh` needs `bash`, `curl` and `python3`.
- **Claude Code:** copy the folder to `~/.claude/skills/image-gen/` and set `IMAGE_RELAY_URL` / `IMAGE_RELAY_TOKEN` in the `env` section of `~/.claude/settings.json`.
- **Claude web / desktop:** copy `relay.env.example` to `relay.env` in the folder and fill in a dedicated token (with `rate_limit`, `allowed_models` and `expires`). Then zip the folder (`zip -r image-gen.zip image-gen`), upload it under Settings → Capabilities → Skills, and allow network egress to the relay's domain.

## Async jobs

`POST /generate` with `"async": true` (or form field `async=1`) validates the request, then returns `202` with `job_id`, `check_back_seconds` (default 30, `jobs.check_back_seconds` in `config.php`) and `poll_url`, and keeps generating after the connection closes. Poll `GET /jobs/{job_id}` with the same token: `status` is `screening` (only when `moderation.second_opinion` or `moderation.image_check` is on: the request is accepted at once and checked inside the job), `running`, `rejected` (the content checks refused it; generic message only), `done` (the normal `/generate` result is merged in) or `failed` (with `error`). Polls are not rate-limited; job files live in `storage/jobs/` and are purged with `retention_hours`. Without `async` the endpoint behaves as before (synchronous). Needs PHP-FPM or mod_php/`php -S`; the skill's `relay.sh` uses async mode.

## Local image generation (mlx-serve, ComfyUI middleware)

If the requested `model` is listed under one of `local_images.endpoints` (`config.php`), `/generate` is sent to that endpoint's OpenAI-compatible `POST {base_url}/images/generations` instead of OpenRouter; any other model goes to OpenRouter exactly as before (OpenRouter settings, retries and timeouts are not touched). Different models can live on different servers or ports. Local models follow `images.allowed_models` like any other model: list them there, or set `local_images.auto_allow => true` to add all of them automatically (per-token `allowed_models` still apply). They are listed in `GET /models` (`local_models`, plus `local_model_info` with each model's quality levels, reference-image support and image cap).

Each endpoint has `base_url`, optional `api_key`, `models`, and may override any shared `local_images` key:

| Key | Meaning |
|---|---|
| `timeout` | seconds the relay waits for one image (set it a little above the server's own limit) |
| `retries` | extra tries after a timeout/5xx; default `0` because a retry queues a second slow job |
| `busy_wait_seconds` | a server answering HTTP 429 "busy" (the ComfyUI middleware runs one job at a time) is waited for: the request or async job pauses for the server's `retry_after` and resubmits, up to this many seconds per image, then fails with 503 `upstream_busy`. There is no relay-side queue, so waiting requests are not ordered; sync requests hold their connection while waiting, so use async |
| `check_back_seconds` | poll interval suggested for async jobs on this endpoint |
| `max_images_per_request` | cap on `n` for this endpoint (images are generated one after another) |
| `quality` / `default_quality` | request field `quality` to diffusion `steps` (`good` 8, `quality` 12, `super_quality` 20) |
| `input_images` | `true` = accepts reference images, sent as base64 `image` (one) or `images` (several); otherwise they are rejected. https links are rejected for local models |
| `omit_size_with_refs` | with references, `size` is only sent when the client passes `aspect_ratio` (the server sizes the output from the references) |
| `sizes` / `default_size` | `aspect_ratio` to `size` |

`quality` is only used for local models; OpenRouter models ignore it. Slow endpoints (the Qwen/ComfyUI one takes 6 to 13 minutes with two references) should be used with `"async": true`; the job then gets a time limit derived from the endpoint's own `timeout`. Override the first endpoint with `LOCAL_IMAGES_URL` / `LOCAL_IMAGES_KEY`.

## Speech (text to speech)

`POST /speech` calls OpenRouter's `/audio/speech` and always returns mp3. Defaults (`speech` in `config.php`): model `elevenlabs/eleven-v4`, voice `george`. `voice` is a premade ElevenLabs name (`sarah`, `adam`, `alice`, ...) or a voice ID. `response_mode` is `url` (saved under `storage/audio`, fetched via `GET /audio/{file}` with the same token), `base64` or `both`. Eleven v4 supports audio tags in the text, e.g. `[whispering]`, and rejects non-default `speed`. `elevenlabs` may carry `seed`, `language_code`, `previous_text`, `next_text`, `voice_settings` (`stability`, `similarity_boost`, `style`, ...) etc.; the allowed keys are listed in `speech.allowed_elevenlabs_options`. Input limits per model are in `speech.max_input_length`. Add `"async": true` to get `202` + a `job_id` at once and poll `GET /jobs/{id}` like image jobs (`status` `running`, then `done` with the same body as a synchronous response, or `failed`); the upstream request then uses `speech.async_timeout` (default 900 s) instead of `speech.timeout` (120 s), so slow or long texts don't depend on the client connection. It counts against the rate limit, skips the keyword prompt filter unless both `moderation.enabled` and `speech.moderation` are true (the latter is off by default), and is recorded in `/history` like images (text, model, voice, status and an audio player; a copy of the mp3 is kept for `history.retention_days`). Cost shows as n/a because OpenRouter's speech response carries no usage data.

```
curl -X POST http://127.0.0.1:8080/speech -H "Authorization: Bearer imgr_..." -H "Content-Type: application/json" -d '{"input":"[cheerfully] Hello there!","voice":"sarah"}'
```

## MCP (Model Context Protocol)

`POST /mcp` is a stateless Streamable HTTP MCP endpoint (protocol versions `2024-11-05` through `2025-11-25`) protected by the same `Authorization: Bearer <token>` header, rate limits, concurrency limits, daily budget, model restrictions and moderation rules as the REST API. It is on by default even if `config.php` has no `mcp` section; set `mcp.enabled` to `false` to disable it.

Exposed tools (filtered dynamically by config and token permissions): `list_models`, `generate_image`, `enhance_prompt` (when `enhance.enabled`), `generate_speech` (when `speech.enabled`) and `get_job`. Only `generate_image`, `enhance_prompt` and `generate_speech` consume the token's rate limit; handshakes, `tools/list`, `list_models` and `get_job` polling do not. Use `async: true` with `get_job` for slow/local models or multiple images so MCP client timeouts are not hit.

```bash
claude mcp add --transport http image-relay http://127.0.0.1:8080/mcp --header "Authorization: Bearer imgr_..."
```
