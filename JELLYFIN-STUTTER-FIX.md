# Jellyfin stutter fix

## What this is

Jellyfin has a known problem: since 10.9 it can serve HLS streams as
fMP4 (fragmented MP4) segments, and a lot of players handle those badly.
This isn't a GateD bug — GateD just happens to sit in front of Jellyfin
as the reverse proxy, which makes it a convenient place to force the
problem off for every client at once. This doc covers what it looks
like, why it happens, and both ways to fix it: per client, or once at
the vhost.

## Symptoms

Streams stop mid-playback or skip around, and how it breaks depends on
the client. The web player (Firefox, Chrome) is the classic case:
playback freezes about 30 seconds in, seeking past it resumes until the
next episode does the same thing. Smart TV apps on WebOS and Tizen
stutter and drop frames. Some browsers lose audio sync. Users report it
as "Jellyfin is broken" while the same file direct-plays fine — the
giveaway is that it only happens on streams that remux or transcode to
HLS.

## Cause

Jellyfin picks the HLS segment container from one query parameter on the
playlist request. `SegmentContainer=mp4` puts `-hls_segment_type fmp4`
on the server's ffmpeg command; if the parameter isn't there, it falls
back to `mpegts`. Whether the client sends it comes from its device
profile — the "Prefer fMP4-HLS" toggle in playback settings, on by
default on several clients.

The mux itself is valid, but ffmpeg's remux path writes timestamp
metadata into the fMP4 output that a number of players can't consume
cleanly. That's where the stalls, skipped frames, and sync drift come
from.

`SegmentContainer` is the only input to the fMP4/mpegts decision, and
Jellyfin has no server-side "use ts" switch, which is what makes a
proxy rewrite work at all. But it isn't the whole recipe: the playlist
URL also carries `VideoCodec` and `AudioCodec` capability claims, and
those feed the transcode job's other decisions — segmentation policy,
for one. A request carrying `SegmentContainer=ts` with a fat codec
claim (`VideoCodec=av1,hevc,h264,vp9`) produces a different ffmpeg job
than a genuinely ts-only client gets — irregular, GOP-boundary
segments instead of uniform ~3s ones — and that job shape is enough to
send some players down a broken code path even though the wire format
is `mpegts`. To fully emulate a TS-capable client, the codec claim has
to be rewritten along with the container.

## Fix option 1: per-client profile

Turn off "Prefer fMP4-HLS" in each client's playback settings. In
jellyfin-web the setting defaults to on for the desktop browsers
(Safari, Firefox, Chrome, Edge Chromium) and is stored per user in that
device's local storage — it isn't synced to the server, so the same user
has to disable it again on every browser and device, and a cleared
profile or reinstall puts it right back. Other clients (Media Player,
Android, Swiftfin) carry their own equivalent toggles. On a server with
a few users and a mix of devices, it doesn't stay fixed.

## Fix option 2: force it at the GateD vhost

One rewrite on the proxy vhost changes the parameter in flight for every
request, so client profiles stop mattering.

1. Create the Jellyfin vhost on the **HTTP/S vhosts** page with the
   basic form (FQDN, backend URL). Tick **forward ws/wss** — Jellyfin
   uses WebSockets for session updates and SyncPlay, and enabling it
   also puts `RewriteEngine on` in the generated config, which the
   rewrite below needs.
2. Click **edit** on the saved vhost to load it into the
   *Advanced » raw vhost config* editor, and paste this inside the
   HTTPS `<VirtualHost>`:

```apache
# Jellyfin: force MPEG-TS HLS segments regardless of client profile.
# SegmentContainer is the sole input to the fMP4/mpegts decision, so
# rewriting it here overrides every client profile at once.
RewriteEngine on
RewriteCond %{QUERY_STRING} ^(.*&)?SegmentContainer=[^&]+(&.*)?$ [NC]
RewriteRule ^/?(.*\.m3u8)$ /$1?%1SegmentContainer=ts%2 [PT,L]
```

3. The m3u8 rewrite covers the container, but it leaves the rest of the
   recipe alone. To normalize the whole playback recipe — so the server
   builds the identical transcode job a ts/h264-only client would get —
   also rewrite `TranscodingUrl` inside the `PlaybackInfo` response.
   Every URL the client fetches afterward is derived from that string:

```apache
# Jellyfin: narrow the codec claim inside PlaybackInfo's TranscodingUrl.
# mod_substitute required; the Accept-Encoding unset keeps the JSON
# uncompressed so the filter can see it (these bodies are a few KB).
<LocationMatch "^/Items/[^/]+/PlaybackInfo">
    RequestHeader unset Accept-Encoding
    AddOutputFilterByType SUBSTITUTE application/json
    Substitute "s|SegmentContainer=[a-z0-9]+|SegmentContainer=ts|i"
    Substitute "s|VideoCodec=[a-z0-9%,]+|VideoCodec=h264|i"
    Substitute "s|AudioCodec=[a-z0-9%,]+|AudioCodec=aac|i"
</LocationMatch>
```

4. Save. The editor runs Apache configtest before installing, so a bad
   line gets refused, not applied.

Details:

- `%1` and `%2` preserve the rest of the query string (`ApiKey`,
  `PlaySessionId`, codec capability lists); `NC` covers clients that
  send the parameter in a different case.
- Requests with no `SegmentContainer` at all don't need a rule — absent
  already means mpegts on the server.
- The pattern catches `master.m3u8`, `main.m3u8`, `live.m3u8`, and audio
  playlists. It deliberately doesn't touch segment fetches
  (`hls1/main/N.ts`) — that extension has to match what ffmpeg actually
  produced for the session, or you'll get 404s.
- The `PlaybackInfo` patterns use a positive character class
  (`[a-z0-9%,]+`) rather than a negated one like `[^&\"]+`, on purpose.
  Jellyfin serializes its responses with System.Text.Json, which escapes
  `&` inside strings as `u0026` — a negated class never sees a
  literal `&`, so it consumes the rest of `TranscodingUrl` (including
  `api_key`) and every subsequent request comes back 401. Matching the
  allowed value characters directly can't overrun the parameter, and
  it covers any client's codec list without per-client literals.
  `AudioCodec` is narrowed to `aac` for the same reason the video claim
  is narrowed: `opus`/`flac` claims can put codecs in the mpegts stream
  that TS has no standard registration for.
- `Substitute` accepts only the flags `i`, `n`, `f`, `q` — there is no
  `g`; matching is already global. The `n` flag means "treat as a
  literal string," which the fixed `SegmentContainer=mp4` form could
  use; the regex forms here need no flag.
- `mod_substitute` as an *output* filter works on any Apache 2.4.x.
  Using it on the *request* body (rewriting `DeviceProfile` in the POST
  itself) needs Apache ≥ 2.4.48 — the response rewrite above doesn't.
- A stream already playing keeps its running transcode session. Start a
  new playback when you test.

## What it costs

MPEG-TS can't carry every codec — AV1 has no registration in it, and
HEVC, VP9, and Dolby Vision are effectively fMP4-only for HLS delivery.
So a source that would have *remuxed* into fMP4 (video copied, no
transcode) now has to be *transcoded* to h264 instead: real encode work
on the server instead of a cheap repackage, and typically more bandwidth
too, since h264 is less efficient than AV1 or HEVC at equal quality.
Dolby Vision playback falls back to HDR.

That's the honest price, and for stutter-prone clients it's still the
right trade — those same sessions were the ones freezing and skipping
anyway. The h264-heavy parts of a library are unaffected either way;
they remux into TS as a pure copy with zero overhead. If one client
genuinely handles fMP4 well — a DV-capable TV is the usual example —
route around the rule per device with the profile toggle, or run that
client's vhost without it.

## Which fix

For a self-hoster who wants playback to just work and can absorb the
transcode cost on non-h264 content, the vhost rewrite is the better
answer: it applies to every user, device, and client with zero ongoing
maintenance, and nothing resets it.

The per-client toggle (fix 1) is the better answer when a specific
client actually benefits from fMP4 — Dolby Vision playback on a capable
TV is the real case — and keeping it there is worth the per-device
maintenance. Note the toggle forces TS for that client exactly the same
way, so the CPU cost exists under either fix whenever the codec needs
it; the choice is whether the exemption is opt-in per device or global
at the proxy.

## Verifying

Vhost access logs land in `/config/logs/<fqdn>-access.log`. This is what
a working rewrite looks like (IPs, item IDs, and timestamps scrubbed):

```
203.0.113.10 - - [DD/Mon/YYYY:HH:MM:SS +0000] "GET /videos/<item-id>/master.m3u8?...&SegmentContainer=mp4&... HTTP/1.1" 200
203.0.113.10 - - [DD/Mon/YYYY:HH:MM:SS +0000] "GET /videos/<item-id>/main.m3u8?...&SegmentContainer=ts&... HTTP/1.1" 200
203.0.113.10 - - [DD/Mon/YYYY:HH:MM:SS +0000] "GET /videos/<item-id>/hls1/main/0.ts?... HTTP/1.1" 200
203.0.113.10 - - [DD/Mon/YYYY:HH:MM:SS +0000] "GET /videos/<item-id>/hls1/main/1.ts?... HTTP/1.1" 200
```

- `master.m3u8` still shows `SegmentContainer=mp4`. The access log
  records the request as the client sent it, before rewriting — that's
  what you want: the profile still asks for fMP4 and the vhost is
  overriding it anyway.
- `main.m3u8` shows `ts`. Jellyfin builds that URL inside the master
  playlist from the query it actually received, so `ts` there means the
  rewrite got through.
- `.ts` segment files mean ffmpeg ran `-hls_segment_type mpegts`. An
  fMP4 session fetches `hls1/main/N.mp4` plus a `-1.mp4` init segment
  instead.

The Jellyfin ffmpeg transcode log for the session shows
`-hls_segment_type mpegts` on the command line if you want it in
writing. If nothing fires, add `LogLevel warn rewrite:trace5` to the
vhost and check that vhost's error log — it shows whether the rules ran
at all and why they didn't match.

## Sources

The per-user, per-device behavior of the "Prefer fMP4-HLS" toggle is
visible in jellyfin-web's settings code (links pinned to commit
`dba50d6`):

- [`userSettings.js` L165–172](https://github.com/jellyfin/jellyfin-web/blob/dba50d6684119e79ee647dda7170643ea2032f35/src/scripts/settings/userSettings.js#L165-L172)
  — the `preferFmp4HlsContainer` getter; the unset default is
  `browser.safari || browser.firefox || browser.chrome || browser.edgeChromium`.
- [`userSettings.js` L116–144](https://github.com/jellyfin/jellyfin-web/blob/dba50d6684119e79ee647dda7170643ea2032f35/src/scripts/settings/userSettings.js#L116-L144)
  — `set()`/`get()` write through `appSettings` keyed by user ID; the
  toggle is saved with `enableOnServer: false`, so it lives in the
  device's local storage and never syncs to the server.
- [`browserDeviceProfile.js` L875–888](https://github.com/jellyfin/jellyfin-web/blob/dba50d6684119e79ee647dda7170643ea2032f35/src/scripts/browserDeviceProfile.js#L875-L888)
  — the toggle feeding `Container: enableFmp4Hls ? 'mp4' : 'ts'` in the
  reported device profile, which is what lands as `SegmentContainer=mp4`
  on the playlist request.
