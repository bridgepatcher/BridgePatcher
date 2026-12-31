#!/usr/bin/env python3
"""Find websites that imitate this project's name or its GitHub Pages site,
and open a tracking issue in this repository for each one."""

import base64
import concurrent.futures as cf
import datetime
import email.utils
import functools
import hashlib
import html
import http.client
import io
import itertools
import json
import os
import random
import re
import shutil
import socket
import ssl
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import safe_net  # noqa: E402
import site_languages as languages  # noqa: E402
from bridgepatcher_tracker import MISLEADS, REDIRECTS, UNCHECKED, Tracker  # noqa: E402
from typosquat_watch import (MAX_DIST, contains_name, fold, fork_of_own_repo, get, lev,  # noqa: E402
                             looks_like, paginate, request, skeleton, summary, unlinked, variants)
from user_agent import BROWSER_USER_AGENTS, user_agent

ORIGINAL = os.environ["ORIGINAL_REPO"]
DRY_RUN = os.environ.get("DRY_RUN", "true").lower() == "true"
SITE_URL = os.environ.get("SITE_URL", "").strip()
KEYWORDS = os.environ.get("KEYWORDS", "").split()
CT_KEYWORDS = os.environ.get("CT_KEYWORDS", "").split()
TLDS = os.environ.get("TLDS", "com net org io app dev").split()
# The project's names are also looked up under every other domain ending there is (see all_endings()), not
# only those in TLDS. Typos of them are only tried under TLDS: with every ending that's over a million lookups
ALL_TLDS = os.environ.get("ALL_TLDS", "false").lower() == "true"
MARKERS = [fold(m.strip()) for m in os.environ.get("CONTENT_MARKERS", "").split("|") if m.strip()]
ALLOWLIST = {h.lower() for h in os.environ.get("ALLOWLIST", "").split()}
# Former names of the project (e.g. OpenCore-Legacy-Patcher-T2): a working website whose address
# contains one counts as a lookalike even if its page doesn't mention the project
FORMER_NAMES = os.environ.get("FORMER_NAMES", "").split()
# Words that lookalike download sites put around the name (get-oclp.com, oclp-download.net).
# They're added to the keywords as written, not to every typo of them.
AFFIXES = [a.lower() for a in os.environ.get("AFFIXES", "").split()]
# Hosting platforms where anyone can claim <name>.<platform> (oclp.netlify.app, oclp.itch.io).
# Those addresses share the platform's wildcard certificate, so they never show up in
# certificate-transparency logs or newly registered domain lists: they're checked directly.
PLATFORMS = [p.lower().lstrip(".") for p in os.environ.get("PLATFORMS", "").split()]
# Former official addresses of the project (e.g. oclp-t2.github.io). They no longer belong to it,
# so they are reported as soon as anything is published there again. While they're down
# (404 or no response) they're skipped. Their issues use their own marker (<host>#live), so a
# closed issue from an earlier check doesn't hide a site that goes live later.
FORMER_HOSTS = [h.lower() for h in os.environ.get("FORMER_HOSTS", "").split()]
FORMER_HOST_MARK = "former official address of this project, no longer ours"
# Known impersonation sites (full addresses, path included, e.g. a copycat fork's GitHub Pages
# project site). Like former addresses they're checked on every run, online or not: while they're
# down they're only listed in the run summary, and an issue is opened as soon as they serve a page.
KNOWN_SITES = os.environ.get("KNOWN_SITES", "").split()
KNOWN_SITE_MARK = "known impersonation site, on the watch list"
# Copycat repositories' websites: GitHub repos that present themselves as this project (found
# with REPO_QUERIES, plus the forks of this repo and their forks) are checked for a website of their own,
# their homepage link and their GitHub Pages project site. Those sites are watched like
# KNOWN_SITES: listed while down, an issue as soon as one serves a page.
REPO_QUERIES = [q.strip() for q in os.environ.get("REPO_QUERIES", "").split("|") if q.strip()]
CHECK_FORKS = os.environ.get("CHECK_FORKS", "true").lower() == "true"
ALLOWLIST_REPOS = {r.lower() for r in os.environ.get("ALLOWLIST_REPOS", "").split()}
COPYCAT_MARK = "website of a copycat repository"
# Status of a listed website that turned out to deceive nobody; it drops off the list a few days later
HARMLESS_FORK = ("✅ a fork's site that deceives nobody (forks' sites are only listed for a fake 404 or "
                 "someone else's downloads)")
HARMLESS_RELATED = ("✅ site of a project of its own that only mentions this one (listed only for a fake 404, "
                    "someone else's downloads or claiming to be this project)")
# Quick runs only check FORMER_HOSTS, KNOWN_SITES and copycat repositories' websites (no
# lookalike, certificate, registration or web search), so a site going live is noticed within hours
QUICK_RUN = os.environ.get("QUICK_RUN", "false").lower() == "true"
# Newly registered domains: how many past days of registrations to check, and the
# names to look for in them (compared without dots, dashes or underscores)
NRD_DAYS = int(os.environ.get("NRD_DAYS", "3"))
NRD_KEYWORDS = [re.sub(r"[^a-z0-9]", "", k.lower()) for k in os.environ.get("NRD_KEYWORDS", "").split()]
# Content farms: sites under any domain name that scrape this project's releases, issues
# and PRs, often with fake "official" Dortania branding and ad overlays. They're found
# through a web search API (Brave Search), since their domains look nothing like ours.
# Without BRAVE_SEARCH_API_KEY this part is skipped.
SEARCH_QUERIES = [q.strip() for q in os.environ.get("SEARCH_QUERIES", "").split("|") if q.strip()]
BRAVE_KEY = os.environ.get("BRAVE_SEARCH_API_KEY", "").strip()
SEARCH_RESULTS = min(int(os.environ.get("SEARCH_RESULTS", "20")), 20)
# Forums, news and video sites that discuss the project legitimately; never flagged as farms
FARM_ALLOWLIST = {h.lower() for h in os.environ.get("FARM_ALLOWLIST", "").split()}
# Script and iframe sources of ad networks typical for scraped "download" pages
AD_NETWORKS = ("googlesyndication.com", "adsbygoogle", "doubleclick.net", "adservice.google",
               "propellerads", "popads.net", "popcash.net", "adsterra", "monetag", "a-ads.com",
               "hilltopads", "clickadu", "exoclick", "juicyads", "ezoic", "mediavine", "taboola",
               "outbrain", "revcontent", "mgid.com", "adcash", "onclickads", "galaksion")
# Pop-under, redirect and push-notification ad networks that malicious ads (fake payment pages,
# phishing logins, browser hijackers, notification spam) commonly come through. Mainstream networks
# (Google, Ezoic, Taboola, ...) are left out: they're in AD_NETWORKS and alone don't mark a site.
MALVERTISING = ("propellerads", "propeller-tracking", "popads.net", "popcash.net", "adsterra",
                "highperformanceformat", "profitablecpmrate", "effectivegatecpm", "toprevenuegate",
                "monetag", "hilltopads", "clickadu", "exoclick", "juicyads", "onclickads", "onclicka.",
                "galaksion", "adcash", "admaven", "ad-maven", "richads", "evadav", "rollerads",
                "pushground", "trafficstars", "zeropark", "clickaine", "realsrv.com", "popunder")
# Attacks the maintainers saw on a lookalike site themselves, for what the scan can't see: ads are only
# loaded in a browser and change per visitor. One per line: host | kind (see ATTACKS) | what was seen, and when
SEEN_THREATS = [[c.strip() for c in line.split("|", 2)] for line in os.environ.get("SEEN_THREATS", "").splitlines()
                if line.strip() and not line.strip().startswith("#")]
# What the maintainers saw on a lookalike site that misleads visitors without attacking them (e.g. made-up
# reviews): marked ⚠️, not ⛔. One per line: host | what was seen, and when
SEEN_MISLEADING = [[c.strip() for c in line.split("|", 1)] for line in os.environ.get("SEEN_MISLEADING", "").splitlines()
                   if line.strip() and not line.strip().startswith("#")]
# Text that an honest page about this fork would contain
DISCLAIMERS = ("not affiliated", "unofficial", "independent community fork", "nicht mit dortania",
               "nicht offiziell", "inoffiziell")
LABEL = "typosquat-site"
# Misattributing articles: news and blog posts (often machine-translated editions such as
# en.soydemac.com) that present this fork's T2 support as news about Dortania's OpenCore Legacy
# Patcher, without naming BridgePatcher or saying it's an unofficial fork. Found through news
# feeds (Bing News, Google News; no key needed) and, with BRAVE_SEARCH_API_KEY, web search.
NEWS_QUERIES = [q.strip() for q in os.environ.get("NEWS_QUERIES", "").split("|") if q.strip()]
# Bing/Google News editions to search, as language-COUNTRY (each costs two requests per query)
NEWS_MARKETS = os.environ.get("NEWS_MARKETS", "en-US").split()
ARTICLE_LABEL = "misattributed-article"
# News sites always searched (through their WordPress search) even when no feed lists them
NEWS_SITES = [h.lower() for h in os.environ.get("NEWS_SITES", "").split()]
# Articles published before this date can't be about this fork's T2 support: until macOS Sequoia
# (announced 2024-06-10) dropped the 2018/2019 MacBook Air, every T2 Mac ran the current macOS
# officially, so there was no T2 support to report. Older OpenCore Legacy Patcher news (e.g. Ars
# Technica's 2023 article on Sonoma for 16-year-old Macs) is about Dortania's own releases.
T2_NEWS_SINCE = datetime.date.fromisoformat(os.environ.get("T2_NEWS_SINCE") or "2024-06-10")
# Language subdomains of translated editions (en.example.com); see edition_hosts()
EDITION_PREFIXES = os.environ.get("EDITION_PREFIXES", "en es de fr it pt br").split()
# Searched on WordPress news sites, through their REST API
SITE_SEARCHES = ["OpenCore Legacy Patcher", "OCLP T2"]
# The upstream project's names, as articles write them. Not with \b: Chinese and Japanese put no space
# around them ("OCLP支持T2芯片"), and their characters count as letters
OCLP_NAMES = re.compile(r"opencore[\s-]*legacy[\s-]*patcher|(?<![a-z0-9_])oclp(?![a-z0-9_])(?![\s-]*t2(?![a-z0-9_]))")
T2_CHIP = re.compile(r"(?<![a-z0-9_])t2(?![0-9])")  # T2, T2s, T2-equipped
# Words that claim support or a new capability (English, Spanish, German, French, Italian, Portuguese;
# other languages: site_languages.py, also for the patterns below).
# "compatible" claims it, the noun only names a topic ("Compatibilité Mac Intel, limites puce T2" -
# linformatique.org, 2026); "adds compatibility" still counts through "adds"
SUPPORT_CLAIM = languages.pattern(languages.SUPPORT_CLAIM, re.compile(
    r"(?<!un)support|(?<!in)compatib(?!ilit|ilid)|now (?:works|runs)|\badds?\b|\bbrings?\b|expands?|extends?|unlocks?|"
    r"soport|admite|ampl[ií]a|llega|unterst[uü]tz|erweitert|bringt|prend en charge|prise en charge|"
    r"[ée]tend|ajoute|supporto|estende|aggiunge|suport|adiciona|amplia"))
# Words that negate a claim or leave T2 Macs out; a sentence containing one doesn't count
# ("doesn't support T2", "schließt T2-Geräte aus", "excepto los Mac T2", "T2 Macs remain unsupported").
# Bare "unsupported" isn't one: "brings Tahoe to unsupported T2 Macs" is a claim.
EXCLUDED = languages.pattern(languages.EXCLUDED, re.compile(
    r"\bnot\b|n't\b|\bno\b(?!\s+mac)|\bwithout\b|\bexcept|\bexclud|\bnever\b|"
    r"\b(?:remains?|are|is|stays?|still|left)\s+unsupported|"
    r"\bnicht\b|\bkein|\bohne\b|\bau(?:ß|ss)er\b|ausgenommen|ausgeschlossen|schlie(?:ß|ss)t\b.*\baus\b|"
    r"\bsin\b|\bexcept[oa]\b|\bsalvo\b|\bexcluy|\bnunca\b|"
    r"\bsauf\b|\bsans\b|\bexclu|\bpas\b|\bne\b|"
    r"\bnon\b|\btranne\b|\beccetto\b|\bsenza\b|\besclu|"
    r"\bn[ãa]o\b|\bsem\b|\bexceto\b|\bexclui"))
# Correction and update notes: they repeat a false claim only to withdraw it ("Update: This article
# originally said OpenCore Legacy Patcher would be an option for Intel Macs to run macOS 27. That has
# been corrected." — Cult of Mac, 2026). A sentence matching this, or right after one, isn't a claim.
RETRACTED = languages.pattern(languages.RETRACTED, re.compile(
    r"\b(?:originally|previously|initially|earlier|first)\s+(?:said|stated|reported|claimed|suggested|wrote|"
    r"listed|mentioned|indicated|implied)\b|\b(?:earlier|previous|prior|original|older)\s+version\b|"
    r"\bcorrect(?:ed|ion)\b|\bretract|\b(?:erroneously|incorrectly|wrongly|mistakenly|falsely)\b|"
    r"\b(?:this|the)\s+(?:article|post|story)\s+(?:has\s+been|was)\s+(?:updated|amended|changed)|"
    r"urspr[uü]nglich|korrigiert|\bkorrektur|f[aä]lschlich|"
    r"\boriginalmente|\binicialmente|\bcorregid|\bcorrecci[oó]n|err[oó]neamente|"
    r"\binitialement|\bcorrig[ée]|\brectifi|par erreur|"
    r"\bcorrezione|\bper errore|\bcorrigid|\bcorre[cç][aã]o"))
# fold() turns "！" and "？" into "!" and "?", which end a sentence without a space in Chinese and Japanese
SENTENCE_END = re.compile(r"(?<=[.!?;])\s+|(?<=[。！？；])|(?<=[!?;])(?=[\u3040-\u30ff\u3400-\u9fff])|\s+[|•·–—]\s+")
# Longer "sentences" are run-on text (lists, scripts, writing without punctuation); not judged
MAX_SENTENCE = 400
# A negation shortly before a claim word ("doesn't support", "no es compatible", "nicht unterstützt")
NEGATED = re.compile(r"(?:\bnot\b|n't\b|\bno\b|\bwithout\b|\bnicht\b|\bkein\w*|\bsin\b|\bpas\b|"
                     r"\bnon\b|\bn[ãa]o\b|\bsem\b|\bnunca\b|\bnever\b)[^.!?]{0,25}$")
# Text that credits the fork correctly; an article containing any of these isn't flagged
CREDITS = ("bridgepatcher", "bridge patcher", "unofficial", "not official", "fork", "bifurcaci",
           "no oficial", "inoffiziell", "nicht offiziell", "non officiel", "non ufficiale", "não oficial",
           "nao oficial", "albert m", "opencore-legacy-patcher-t2", "opencore legacy patcher t2", "oclp-t2",
           "oclp t2")
UNOFFICIAL = languages.pattern(languages.UNOFFICIAL)
FORK_WORDS = languages.pattern(languages.FORK)
# Earlier real-world case against the upstream project, linked in every issue as a reference
PRIOR_CASE = ("For a real example of how such a site operated and was taken down, see Dortania's "
              "write-up on opencorelegacypatcher.com: "
              "https://github.com/dortania/OpenCore-Legacy-Patcher/issues/1120")
MARKER = "<!-- typosquat-site:{} -->"
UA = user_agent()
HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
DOWNLOAD_EXT = re.compile(r"\.(dmg|pkg|zip|app|exe|iso)(\?|#|$)", re.I)
# A link or button also counts as a download when its label says so, even if the URL has
# no file extension (e.g. a "Download macOS" button pointing to a GitHub releases page,
# a file host or the site's own /download page)
DOWNLOAD_WORDS = languages.pattern(languages.DOWNLOAD, re.compile(r"download"))
DOWNLOAD_PATH = re.compile(r"/(?:releases|downloads?)(?:/|$)", re.I)
DOWNLOAD_ATTR = re.compile(r"(?:^|\s)download(?:\s*=|\s|/|$)", re.I)
CLICKABLE = re.compile(r"<(a|button)\b([^>]*)>(.*?)</\1\s*>", re.I | re.S)
URL_ATTR = re.compile(r"""\b(?:href|data-href|data-url|data-link|data-download|formaction)\s*=\s*(["'])(.*?)\1""",
                      re.I | re.S)
JS_URL = re.compile(r"""(?:location(?:\.href)?\s*=|location\.(?:assign|replace)\s*\(|window\.open\s*\()\s*["'`]([^"'`]+)["'`]""",
                    re.I)
LABEL_ATTR = re.compile(r"""\b(?:title|aria-label|alt|class|id|value)\s*=\s*(["'])(.*?)\1""", re.I | re.S)
TAG = re.compile(r"<[^>]+>")

socket.setdefaulttimeout(10)


# --------------------------------------------------------------- network --

def resolve(host):
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(host, 443)})
    except (OSError, UnicodeError):
        return []


# With SITE_BLOCK_FALLBACK=true (the Windows job of the watch workflows), a site that blocks the runner
# (bot challenge or CDN block page, HTTP 429) or doesn't answer it at all (timeout, connection reset or
# refused: an IP block can look like that) stops the scan when it's about to be reported as down (see
# confirm_down()), before anything is filed, so the workflow's Linux fallback job checks it instead.
# Lookalike candidates that block the runner are only left out, as before: thousands are checked, and
# some always block GitHub's runners (Linux ones too), so stopping for them would hand nearly every run
# to Linux. The fallback itself has nowhere else to go, so there a blocked or silent site counts as down.
SITE_BLOCK_FALLBACK = os.environ.get("SITE_BLOCK_FALLBACK", "false").lower() == "true"
# Before that, a block is met in two steps: fetch() tries the other browsers' user agents
# (BROWSER_USER_AGENTS) when a site blocks the default one, and with VPN_FALLBACK=true a site that still
# blocks the runner (or doesn't answer it) when it's about to be reported as down stops the scan, so
# vpn_fallback.py runs it again through a VPN (Cloudflare WARP) with VPN_ACTIVE=true: a site that blocks
# GitHub's IP addresses is still checked, and reported as what it is, from another address.
VPN_FALLBACK = os.environ.get("VPN_FALLBACK", "false").lower() == "true"
VPN_ACTIVE = os.environ.get("VPN_ACTIVE", "false").lower() == "true"
# When every user agent is still blocked (or gets no answer), fetch() tries once more with the TLS and
# HTTP/2 handshake of a real browser (curl_cffi): bot protection can tell Python's own TLS client apart
# from a browser by its handshake alone (its JA3/JA4 fingerprint), whatever the User-Agent says.
# Certificates are verified as usual. Without curl_cffi installed this step is skipped.
MAX_TLS_REDIRECTS = 5
TLS_BROWSERS = ("safari", "safari_ios", "chrome", "firefox", "edge")
# Bot challenges and firewall block pages of the big CDNs (Cloudflare, Akamai, Sucuri, Imperva)
BLOCK_PAGE = re.compile(
    r"<title>\s*(?:Just a moment\.\.\.|Attention Required! \| Cloudflare)\s*</title>|challenges\.cloudflare\.com"
    r"|errors\.edgesuite\.net|Sucuri WebSite Firewall - Access Denied|Incapsula incident ID", re.I)
# Bot checks that a host shows with HTTP 200 instead of the website (Imunify360's "One moment, please...", as
# on Namecheap's hosting). By title alone, so a page that only mentions one isn't taken for it.
CHALLENGE_PAGE = re.compile(r"<title>\s*(?:One moment, please|Just a moment)(?:\.\.\.|…)\s*</title>", re.IGNORECASE)
# Statuses a site may answer a user agent it doesn't like with: fetch() tries the other browsers then
UA_REFUSED = (403, 406, 429, 503)


class SiteBlocked(BaseException):
    """A site that's about to be reported as down blocks the runner (VPN_FALLBACK or SITE_BLOCK_FALLBACK).
    BaseException, so the scan's own "except Exception" error handling doesn't swallow it and file the
    site as down."""


# host -> why its last fetch() didn't get the site's own answer: a block page or 429 from that same
# host, or no answer although its name resolved (a name that doesn't resolve isn't noted: no IP block
# can cause that)
NO_ANSWER = {}
# host -> the user agent that last got through to it, tried first from then on (see fetch())
HOST_UA = {}
# host -> the browser (TLS_BROWSERS) whose TLS handshake last got through to it, tried first from then on
HOST_TLS = {}


def no_answer(err):
    """Why fetch() got no answer (err: the exception, or URLError's reason), or None if it can't be a block."""
    network = (isinstance(err, (OSError, http.client.HTTPException))
               and not isinstance(err, (socket.gaierror, safe_net.NotPublic)))
    return f"{type(err).__name__}: {err}"[:120] if network else None


def confirm_down(host):
    """Call before reporting host as down. Raises SiteBlocked when its last fetch() was blocked or got
    no answer (NO_ANSWER): with VPN_FALLBACK (and no VPN yet), so vpn_fallback.py runs the scan again
    through the VPN, and with SITE_BLOCK_FALLBACK, so the Linux fallback checks it instead."""
    why = NO_ANSWER.get(host.lower())
    if not why:
        return
    if VPN_FALLBACK and not VPN_ACTIVE:
        print(f"::notice::{host} looks down from this runner, but it may be blocking its IP address ({why}); "
              f"stopping so the scan runs again through a VPN", flush=True)
        raise SiteBlocked(f"{host} ({why})")
    if SITE_BLOCK_FALLBACK:
        print(f"::notice::{host} looks down from this runner, but it may be blocking it ({why}); stopping so "
              f"the Linux fallback job checks it", flush=True)
        raise SiteBlocked(f"{host} ({why})")


def blocked(status, headers, body):
    """Whether an error response is a bot challenge or block page rather than the site's own answer."""
    return status == 429 or (status in (403, 503) and (
        (headers.get("cf-mitigated") or "").lower() == "challenge" or bool(BLOCK_PAGE.search(body))))


# How long fetch() keeps trying other user agents on one address, which all may take their time to answer
FETCH_BUDGET = 120
# Elements the checks read together with their end tag, e.g. <script>...</script>
PAIRED_TAGS = ("script", "style", "noscript", "a", "button", "article", "main", "title", "h1")
MAX_UNCLOSED = 50
MAX_TAIL = 20_000
MAX_META = 20_000


def tame(page):
    """The page without what only makes the checks slow. They search from every "<tag" for its ">" and end tag,
    so a page of nothing but start tags would keep one busy for hours and with it the whole scan. What's
    after such tags is kept, so they can't be used to hide something from the checks either:
      - of an element's start tags after its last end tag, only MAX_UNCLOSED stay tags (the others can't match)
      - after MAX_UNCLOSED "<tag" without a ">", one is added
      - text after the last ">" (never a whole tag) is cut to MAX_TAIL, a meta tag to MAX_META"""
    page = page[:page.rfind(">") + 1 + MAX_TAIL]
    out, unclosed = [], 0
    for piece in re.split(r"(>|<(?=[a-z]))", page, flags=re.IGNORECASE):
        unclosed = 0 if piece == ">" else unclosed + (piece == "<")
        if unclosed > MAX_UNCLOSED:
            out.append(">")
            unclosed = 1
        out.append(piece)
    page = "".join(out)
    page = re.sub(r"<meta\b[^>]*", lambda m: m.group(0)[:MAX_META], page, flags=re.IGNORECASE)
    for tag in PAIRED_TAGS:
        last = max((m.start() for m in re.finditer(rf"</{tag}\b", page, re.IGNORECASE)), default=0)
        seen = itertools.count(1)
        page = page[:last] + re.sub(rf"<(?={tag}\b)", lambda _m, n=seen: "<" if next(n) <= MAX_UNCLOSED else " ",
                                    page[last:], flags=re.IGNORECASE)
    return page


def _fetch_as(url, host, agent, limit, error_body, any_type):
    """One GET of url with the user agent agent (see fetch()). Returns (status, final_url, html, why, refused):
    why: the block page or missing answer to note in NO_ANSWER (None if the site answered), refused: the
    site answered with a status it may give a user agent it doesn't like (UA_REFUSED)."""
    why = None
    for ctx in (ssl.create_default_context(), ssl._create_unverified_context()):
        req = urllib.request.Request(url, headers={"User-Agent": agent, "Accept": "text/html,*/*;q=0.8"})
        try:
            with safe_net.open_url(req, timeout=15, context=ctx) as r:
                ctype = r.headers.get("Content-Type", "")
                body = r.read(limit) if (any_type or "html" in ctype or "text" in ctype) else b""
                text, final = languages.decode_page(body, ctype), r.geturl()
                same_host = (urllib.parse.urlsplit(final).hostname or "").lower() == host
                why = f"HTTP {r.status} bot check page" if same_host and CHALLENGE_PAGE.search(text) else None
                return r.status, final, text if any_type else tame(text), why, False
        except urllib.error.HTTPError as e:
            body = ""
            final = e.geturl() or url
            same_host = (urllib.parse.urlsplit(final).hostname or "").lower() == host
            try:
                ctype = e.headers.get("Content-Type", "")
                raw = e.read(limit or 65536) if ("html" in ctype or "text" in ctype) else b""
                body = languages.decode_page(raw, ctype)
            except Exception:
                pass
            # Only a block by the site itself: one after a redirect elsewhere (e.g. a gitlab.io name
            # that doesn't exist, sent on to gitlab.com's sign-in page) is another site's answer
            if blocked(e.code, e.headers, body) and same_host:
                why = f"HTTP {e.code} block page"
            return e.code, final, tame(body) if error_body else "", why, same_host and e.code in UA_REFUSED
        except urllib.error.URLError as e:
            why = no_answer(e.reason)
            if isinstance(e.reason, ssl.SSLError):
                continue  # retry once without certificate verification
            break
        except Exception as e:  # e.g. a timeout or reset while reading the page
            why = no_answer(e)
            break
    return None, url, "", why, False


def _open_tls(session, resolve_option, url):
    """session.get() with safe_net's rules: every redirect is followed here, only to public addresses, and
    curl connects to the very address that was checked (resolve_option: CurlOpt.RESOLVE)."""
    for _ in range(MAX_TLS_REDIRECTS + 1):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise safe_net.NotPublic(f"{url[:80]} isn't a web address")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        ips = list(dict.fromkeys(info[4][0] for info in safe_net.public_addresses(parts.hostname, port)))
        listed = ",".join(f"[{ip}]" if ":" in ip else ip for ip in ips)
        session.curl_options = {resolve_option: [f"{parts.hostname}:{port}:{listed}"]}
        r = session.get(url, timeout=15, stream=True, allow_redirects=False)
        there = r.headers.get("Location")
        if r.status_code not in (301, 302, 303, 307, 308) or not there:
            return r
        r.close()
        url = urllib.parse.urljoin(url, there)
    raise OSError("too many redirects")


def _fetch_tls(url, host, limit, error_body, any_type):
    """GET url with the TLS handshake and headers of a real browser (TLS_BROWSERS, see fetch()).
    Returns (status, final_url, html) from the first browser the site lets in, or None."""
    try:
        from curl_cffi import CurlError, CurlOpt
        from curl_cffi import requests as browser_tls
    except ImportError:
        return None
    first = HOST_TLS.get(host, TLS_BROWSERS[0])
    for browser in [first] + [b for b in TLS_BROWSERS if b != first]:
        try:
            with browser_tls.Session(impersonate=browser) as session:
                r, late = _open_tls(session, CurlOpt.RESOLVE, url), time.monotonic() + safe_net.PAGE_DEADLINE
                try:
                    ctype = r.headers.get("Content-Type", "")
                    raw = b""
                    if any_type or "html" in ctype or "text" in ctype:
                        for chunk in r.iter_content():
                            raw += chunk
                            if len(raw) >= limit or time.monotonic() > late:
                                break
                    body = languages.decode_page(raw[:limit], ctype)
                    body = body if any_type else tame(body)
                    status, final = r.status_code, str(r.url)
                finally:
                    r.close()
        except (CurlError, OSError, ValueError) as e:  # no answer to this browser either, or a certificate error
            print(f"  {host}: {browser} TLS handshake failed ({type(e).__name__}: {str(e)[:80]})")
            continue
        same_host = (urllib.parse.urlsplit(final).hostname or "").lower() == host
        if same_host and (CHALLENGE_PAGE.search(body) or (
                status >= 400 and (blocked(status, r.headers, body) or status in UA_REFUSED))):
            continue
        if host not in HOST_TLS:
            print(f"  {host} blocks Python's TLS client, but lets in {browser}'s TLS handshake")
        HOST_TLS[host] = browser
        return status, final, body if (status < 400 or error_body) else ""
    return None


def fetch(url, limit=2_000_000, error_body=False, any_type=False):
    """GET a page without running anything. Returns (status, final_url, html).
    With error_body, the page sent along with an error status (e.g. a 404 page) is returned too; with
    any_type, a body of any content type (e.g. a script), not only HTML and text.
    When the site blocks the default user agent (a block page, or 403/406/429/503), the other browsers'
    user agents (BROWSER_USER_AGENTS) are tried in turn, and the first that gets through is used for that
    site from then on. When none gets through, a real browser's TLS handshake is tried (TLS_BROWSERS).
    A block or no answer that's left is noted in NO_ANSWER (see confirm_down())."""
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    NO_ANSWER.pop(host, None)
    if host in HOST_TLS:
        result = _fetch_tls(url, host, limit, error_body, any_type)
        if result:
            return result
        HOST_TLS.pop(host, None)  # no longer gets through: the user agents are tried again first
    first = HOST_UA.get(host, UA)
    first_result, late = None, time.monotonic() + FETCH_BUDGET
    for agent in [first] + [a for a in (UA,) + BROWSER_USER_AGENTS if a != first]:
        status, final, page, why, refused = _fetch_as(url, host, agent, limit, error_body, any_type)
        if first_result is None:
            first_result = (status, final, page, why)
        if status is None and why is None:
            break  # the name doesn't resolve: no user agent changes that
        if status is None:
            break  # no answer at all: an IP block, if anything, not one of the user agent (see confirm_down())
        if not (why or refused):
            if agent != first:
                print(f"  {host} blocks the user agent {first[:60]}..., but lets in {agent[:60]}...")
                HOST_UA[host] = agent
            return status, final, page
        if time.monotonic() > late:
            print(f"  {host} answers too slowly to try the other user agents")
            break
    status, final, page, why = first_result
    # No user agent got through: try a real browser's TLS handshake (not for a name that doesn't resolve)
    if status is not None or why:
        result = _fetch_tls(url, host, limit, error_body, any_type)
        if result:
            return result
    # Nothing got through: the default user agent's answer stands
    if why:
        NO_ANSWER[host] = why
    return status, final, page


# Biggest answer read from a public service (crt.sh, WhoisDS, RDAP, news feeds, ...), also once unzipped
MAX_ANSWER = 100 * 1024 * 1024


def fetch_json(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    for attempt in range(4):
        try:
            with safe_net.open_url(req, timeout=timeout, deadline=3 * timeout) as r:
                return json.loads(safe_net.read_limited(r, MAX_ANSWER))
        except urllib.error.HTTPError as e:
            # rdap.org and crt.sh rate-limit bursts: wait and retry instead of reporting "no data"
            if e.code not in (429, 502, 503, 504) or attempt == 3:
                raise
            wait = e.headers.get("retry-after")
            time.sleep(min(int(wait), 30) if wait and wait.isdigit() else 3 * (attempt + 1))


# ------------------------------------------------------------ discovery --

def site_info(owner, name):
    pages = get(f"/repos/{ORIGINAL}/pages") or {}
    url = SITE_URL or pages.get("html_url") or f"https://{owner}.github.io/{name}/"
    parts = urllib.parse.urlsplit(url)
    return url, parts.hostname.lower(), parts.path or "/"


# Latin letters that have a Cyrillic twin, for internationalized (IDN) lookalike domains
CYRILLIC_TWINS = {"a": "а", "c": "с", "e": "е", "i": "і", "j": "ј", "o": "о", "p": "р",
                  "s": "ѕ", "x": "х", "y": "у"}


def unpuny(host):
    """Show punycode labels (xn--...) the way browsers display them."""
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def homograph_variants(keyword):
    """The keyword with Cyrillic lookalike letters, encoded as punycode labels."""
    kw = keyword.lower()
    spelled = {kw[:i] + CYRILLIC_TWINS[c] + kw[i + 1:] for i, c in enumerate(kw) if c in CYRILLIC_TWINS}
    spelled.add("".join(CYRILLIC_TWINS.get(c, c) for c in kw))
    out = set()
    for v in spelled - {kw}:
        try:
            out.add(v.encode("idna").decode("ascii"))
        except UnicodeError:
            pass
    return out


def _flat(text):
    return re.sub(r"[^a-z0-9]", "", fold(text))


def former_name_in_host(host):
    """Former project names contained in a hostname (ignoring the TLD, separators and lookalike letters)."""
    flat = _flat("".join(unpuny(host).lower().split(".")[:-1]))
    return [n for n in FORMER_NAMES if _flat(n) and _flat(n) in flat]


def former_name_pages():
    """<former name>.github.io: GitHub Pages addresses anyone could claim with a former project name."""
    hosts = set()
    for n in FORMER_NAMES:
        for v in {n.lower(), n.lower().replace("-", "")}:
            if HOST_LABEL.match(v):
                hosts.add(f"{v}.github.io")
    return hosts


def _words(keyword):
    return [w for w in re.split(r"[-_.\s]+", keyword.lower()) if w]


def name_forms(keyword):
    """The keyword's words in every order, joined with and without dashes, each also as a plural:
    legacy-opencore-patcher, legacyopencorepatcher, opencorelegacypatchers, ... Typo variants
    alone miss these, because reordering words or adding a letter is more than two typos."""
    words = _words(keyword)
    orders = itertools.permutations(words) if len(words) <= 3 else [words]
    out = set()
    for order in orders:
        for sep in ("", "-"):
            v = sep.join(order)
            out.update((v, v + "s"))
    return {v for v in out if HOST_LABEL.match(v)}


def affixed(keyword):
    """The keyword with AFFIXES in front or behind: getoclp, oclp-download, ..."""
    words = _words(keyword)
    out = set()
    for base in {"".join(words), "-".join(words)}:
        for a in AFFIXES:
            for sep in ("", "-"):
                out.update((a + sep + base, base + sep + a))
    return {v for v in out if HOST_LABEL.match(v)}


def platform_of(host):
    """The hosting platform a host is a subdomain of (e.g. "netlify.app"), or ""."""
    return next((p for p in PLATFORMS if host.endswith("." + p)), "")


def domain_candidates(keywords):
    hosts = set()
    for kw in keywords:
        labels = {v for v in variants(kw) if HOST_LABEL.match(v)} | name_forms(kw) | affixed(kw)
        for v in labels | homograph_variants(kw):
            hosts.update(f"{v}.{tld}" for tld in TLDS)
        # Platform subdomains only for the name itself (GitHub account names: at most 39 characters)
        for v in name_forms(kw):
            hosts.update(f"{v}.{p}" for p in PLATFORMS if len(v) <= 39)
    return hosts


# Every domain ending: the Public Suffix List, which browsers use too
SUFFIX_LIST = "https://publicsuffix.org/list/public_suffix_list.dat"
SUFFIX_LIST_END = "// ===END ICANN DOMAINS==="  # what follows are companies' domains, such as github.io (see PLATFORMS)
SECOND_LEVELS = ("co", "com", "net", "org")  # .com.cn, .co.uk; the others are for schools, cities, ...
MIN_ENDINGS = 1000  # fewer than this can't be the whole list
# How long to look for the names under every ending (seconds); what's left then is skipped in this run
ENDINGS_BUDGET = 900


def idna(name):
    """A domain name or ending as the DNS has it (中国 -> xn--fiqs8s), or "" if it can't be one."""
    try:
        name = name.lower().encode("idna").decode("ascii")
    except UnicodeError:
        return ""
    return name if all(HOST_LABEL.match(label) for label in name.split(".")) else ""


def suffixes(text):
    """The endings anyone may register a name under, from the text of the Public Suffix List: all top-level
    domains, and SECOND_LEVELS below them."""
    out = set()
    for line in text.partition(SUFFIX_LIST_END)[0].splitlines():
        rule = line.strip()
        if not rule or rule.startswith(("//", "!")):
            continue
        # "*.bd": names are registered below any second level
        endings = [f"{second}.{rule[2:]}" for second in SECOND_LEVELS] if rule.startswith("*.") else [rule]
        for ending in filter(None, map(idna, endings)):
            labels = ending.split(".")
            if ending != "arpa" and (len(labels) == 1 or (len(labels) == 2 and labels[0] in SECOND_LEVELS)):
                out.add(ending)
    return out


def all_endings():
    """suffixes() of today's Public Suffix List, or none if it can't be loaded."""
    try:
        with safe_net.open_url(urllib.request.Request(SUFFIX_LIST, headers={"User-Agent": UA}), timeout=30) as r:
            found = suffixes(safe_net.read_limited(r, MAX_ANSWER).decode("utf-8", "replace"))
    except (OSError, http.client.HTTPException) as e:
        print(f"::warning::The list of all domain endings is unavailable ({e}); only TLDS are checked in this run.")
        return set()
    if len(found) < MIN_ENDINGS:
        print(f"::warning::The list of all domain endings is incomplete ({len(found)}); only TLDS are checked in this run.")
        return set()
    return found


def names_under_all_endings(keywords):
    """Domains with one of the keywords as their name (also reordered or as a plural, see name_forms()) under
    any ending that isn't in TLDS, as far as they're registered and have an address."""
    if not ALL_TLDS:
        return set()
    endings = all_endings() - {idna(tld) for tld in TLDS}
    hosts = [f"{v}.{ending}" for v in sorted({v for kw in keywords for v in name_forms(kw)}) for ending in sorted(endings)]
    random.shuffle(hosts)  # so it isn't always the same ones that are skipped when time runs out
    late = time.monotonic() + ENDINGS_BUDGET

    def look_up(host):
        """Whether host is registered, None if there was no time left."""
        if time.monotonic() > late:
            return None
        # Some registries give every name an address, registered or not, and show a page that offers it, with
        # the name on it: only a registered one has nameservers. If that lookup fails (None), it's left out too
        return bool(resolve(host) and nameservers(host))

    with cf.ThreadPoolExecutor(max_workers=64) as ex:
        registered = dict(zip(hosts, ex.map(look_up, hosts)))
    skipped = sum(v is None for v in registered.values())
    found = {h for h, v in registered.items() if v}
    print(f"{len(found)} of {len(hosts)} domains with the project's name under {len(endings)} other endings are registered")
    if skipped:
        print(f"::warning::No time left to look up {skipped} of {len(hosts)} domains under other endings in this run.")
    return found


def ct_hosts(keyword):
    """Hostnames from certificate-transparency logs that contain the keyword."""
    q = urllib.parse.quote(f"%{keyword}%")
    url = f"https://crt.sh/?q={q}&output=json&exclude=expired&deduplicate=Y"
    for attempt in range(3):
        try:
            rows = fetch_json(url, timeout=90)
            names = set()
            for row in rows:
                for n in (row.get("name_value") or "").split("\n"):
                    n = n.strip().lower().lstrip("*.")
                    if n and "@" not in n:
                        names.add(n)
            return names
        except Exception as e:
            print(f"  crt.sh attempt {attempt + 1} for '{keyword}' failed: {e}")
            time.sleep(15)
    print(f"::warning::Certificate-transparency lookup for '{keyword}' failed; skipped this run.")
    return set()


def github_pages_candidates(site_host, site_path):
    """Lookalike <user>.github.io accounts that actually exist."""
    if not site_host.endswith(".github.io"):
        return {}
    user = site_host.split(".")[0]
    found = {}
    for v in variants(user):
        if v != user and HOST_LABEL.match(v) and get(f"/users/{v}"):
            found[f"{v}.github.io"] = site_path
    return found


def nrd_domains(days):
    """Domains registered in the last `days` days, from WhoisDS's free daily lists."""
    domains = set()
    today = datetime.datetime.now(datetime.timezone.utc).date()
    for back in range(1, days + 1):
        day = (today - datetime.timedelta(days=back)).isoformat()
        token = base64.b64encode(f"{day}.zip".encode()).decode()
        url = f"https://whoisds.com/whois-database/newly-registered-domains/{token}/nrd"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with safe_net.open_url(req, timeout=90, deadline=300) as r:
                data = safe_net.read_limited(r, MAX_ANSWER)
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                left = MAX_ANSWER
                for name in z.namelist():
                    with z.open(name) as member:
                        text = safe_net.read_limited(member, left)
                    left -= len(text)
                    domains.update(line.strip().lower() for line in text.decode("ascii", "ignore").split())
        except Exception as e:
            print(f"::warning::Newly registered domain list for {day} unavailable: {e}")
    print(f"{len(domains)} newly registered domains checked")
    return domains


def nrd_match(domain):
    """True if the domain's name contains, or is a near-miss of, one of NRD_KEYWORDS."""
    label = re.sub(r"[^a-z0-9]", "", fold(unpuny(domain).split(".")[0]))
    for kw in NRD_KEYWORDS:
        if kw in label:
            return True
        dist = MAX_DIST if len(kw) >= 8 else 1  # short names only allow one typo
        if abs(len(label) - len(kw)) <= dist and (
                skeleton(label) == skeleton(kw) or lev(label, kw) <= dist):
            return True
    return False


# -------------------------------------------------------- cybersquatting --
# Typosquatting misspells the project's name, cybersquatting takes the name itself: somebody else
# registers it under another TLD or on a hosting platform, often only to hold or sell it. Such a domain
# may never show a page that names the project, so it's looked up in the DNS (see cybersquats()).

# Names shorter than this (e.g. a four-letter abbreviation) mean many things: a domain that merely
# contains one, or that's registered without a page about the project, says nothing
SQUAT_MIN_LENGTH = 6
# Domain marketplaces and parking services: the page's host after redirects, or the domain's nameservers
DOMAIN_MARKETS = ("sedo.com", "sedoparking.com", "dan.com", "undeveloped.com", "afternic.com", "bodis.com",
                  "parkingcrew.net", "above.com", "atom.com", "squadhelp.com", "hugedomains.com", "parklogic.com")
# Dedicated parking-page asset hosts loaded by domains served directly from a parking IP (without
# redirecting or changing nameservers), e.g. Sedo (img.sedoparking.com) and Spaceship (parking.spaceship-cdn.com)
PARKING_ASSETS = ("sedoparking.com", "parking.spaceship-cdn.com", "parkingcrew.net", "parklogic.com", "bodis.com")
ASSET_URL = re.compile(
    r"""<(?:script|link|img|iframe)\b[^>]*?(?<![\w-])(?:src|href)\s*=\s*(?:(["'])(.*?)\1|([^\s"'<>]+))""",
    re.IGNORECASE,
)
FOR_SALE = languages.pattern(languages.FOR_SALE, re.compile(
                      r"\bdomain(?: name)?\b.{0,60}\b(?:is|may be|could be) (?:available )?for sale\b"
                      r"|\bbuy this domain\b|\bthis domain(?: name)? is (?:parked|available for purchase)\b"
                      r"|\bdomain\b.{0,60}\bsteht zum verkauf\b"))


def squat_type(host):
    """"Cybersquatting" if a hostname carries the project's exact name (current or former, also with words
    around it), "Typosquatting" if it's a misspelled, reordered or lookalike spelling, "" if it's neither."""
    platform = platform_of(host)
    parts = (host[: -len(platform) - 1] if platform else host.rpartition(".")[0]).lower().split(".")
    names = [n.lower() for n in KEYWORDS + FORMER_NAMES]
    # Without fold(): a name spelled with lookalike letters isn't the exact name
    plain = [re.sub(r"[^a-z0-9]", "", p) for p in parts]
    if any(p in {_flat(n)} | {_flat(v) for v in affixed(n)} for n in names for p in plain):
        return "Cybersquatting"
    # Before looking for a name inside a longer one: a name reordered may contain a shorter one
    if any(p in {_flat(v) for v in name_forms(n)} and _flat(n) not in p for n in names for p in plain):
        return "Typosquatting"
    if any(len(_flat(n)) >= SQUAT_MIN_LENGTH and _flat(n) in p for n in names for p in plain):
        return "Cybersquatting"
    for n in names:
        spellings = {_flat(v) for v in variants(n)}
        if any(_flat(unpuny(p)) in spellings or (len(_flat(n)) >= SQUAT_MIN_LENGTH and looks_like(unpuny(p), n))
               for p in parts):
            return "Typosquatting"
    return ""


def nameservers(domain):
    """The nameservers a domain is delegated to, from Google's public DNS over HTTPS: a registered domain has
    some even if it has no website, under every TLD (RDAP doesn't cover them all). [] if there are none,
    None if the lookup failed."""
    try:
        name = domain.encode("idna").decode("ascii")
        data = fetch_json(f"https://dns.google/resolve?{urllib.parse.urlencode({'name': name, 'type': 'NS'})}", timeout=15)
    except (OSError, ValueError, http.client.HTTPException):
        return None
    if data.get("Status") not in (0, 3):  # NOERROR, NXDOMAIN
        return None
    return sorted({a["data"].rstrip(".").lower() for a in data.get("Answer", []) if a.get("type") == 2})


def _asset_hosts(page):
    """Hostnames of scripts, stylesheets, images and frames embedded in page."""
    hosts = set()
    for _q, quoted, bare in ASSET_URL.findall(page or ""):
        host = (urllib.parse.urlsplit(quoted or bare).hostname or "").lower()
        if host:
            hosts.add(host)
    return hosts


def for_sale(final, page, servers=()):
    """Is a domain parked or offered for sale? final, page: where its address leads; servers: its nameservers."""
    hosts = [(urllib.parse.urlsplit(final).hostname or "").lower(), *servers]
    return (any(host_in(h, DOMAIN_MARKETS) for h in hosts)
            or any(host_in(h, PARKING_ASSETS) for h in _asset_hosts(page))
            or bool(FOR_SALE.search(page_text(page))))


# Below this much visible text, a page may be a placeholder rather than somebody's website
SITE_MIN_TEXT = 500
PLACEHOLDER = languages.pattern(languages.PLACEHOLDER, re.compile(
                         r"\bcoming soon\b|\bunder construction\b|\bparked (?:domain|free)\b|\bdefault (?:web ?)?page\b|\bwelcome to nginx\b"
                         r"|\bindex of /|\b(?:account|domain|site|website) (?:has been |is )?suspended\b"))
# A script that checks for search engine bots, to show visitors another page than the one fetched here
SPIDER_CHECK = re.compile(r"\bis_?spider\b", re.I)


def unrelated_site(host):
    """Does a domain show a website of its own that has nothing to do with the project? Not a parked, empty or
    placeholder page, one that names the project, attacks its visitors or treats bots differently, nor one
    that couldn't be checked: those say nothing about what the domain is for."""
    status, final, page = fetch(f"https://{host}/")
    if not page:
        status, final, page = fetch(f"http://{host}/")
    if not status or status >= 400 or host in NO_ANSWER:
        return False
    low, text = fold(page), page_text(page)
    if (len(text) < SITE_MIN_TEXT or PLACEHOLDER.search(text) or any(m in low for m in MARKERS) or OCLP_NAMES.search(low)
            or for_sale(final, page, nameservers(registrable(host)) or ())):
        return False
    return not (any(SPIDER_CHECK.search(s) for s in site_scripts(page, final)) or site_threats(page, final))


# ------------------------------------------------------------- redirects --
# A page can also send visitors on by itself, which fetch() doesn't see: with a meta refresh, or with a
# script. A script's only counts if it's short and on a page with hardly any text: others mostly do it after
# a click, or only in some cases.
MAX_REDIRECT_SCRIPT = 1500
META_REFRESH = re.compile(r"""<meta\b(?=[^>]*\bhttp-equiv\s*=\s*["']?refresh\b)[^>]*\bcontent\s*=\s*"""
                          r"""(?:"\s*(\d+)[^"]*?url\s*=\s*([^"]+)"|'\s*(\d+)[^']*?url\s*=\s*([^']+)')""", re.IGNORECASE)
MAX_PAGE_REDIRECTS = 3
MAX_REFRESH_SECONDS = 15


def page_redirect(page, base):
    """The address a page sends its visitors to by itself (see META_REFRESH), or None."""
    m = META_REFRESH.search(page)
    if m and int(m.group(1) or m.group(3)) <= MAX_REFRESH_SECONDS:
        target = link_target((m.group(2) or m.group(4)).strip(" '\""), base)
    elif len(page_text(page)) < SITE_MIN_TEXT and not CHALLENGE_PAGE.search(page):
        scripts = "\n".join(s for s in re.findall(r"<script\b[^>]*>(.*?)</script\s*>", page, re.IGNORECASE | re.DOTALL)
                            if len(s) <= MAX_REDIRECT_SCRIPT)
        # window.open() needs a click, so it isn't a redirect
        found = next((j for j in JS_URL.finditer(scripts) if not j.group(0).startswith("window.open")), None)
        target = link_target(found.group(1), base) if found else None
    else:
        target = None
    if not target or urllib.parse.urldefrag(target)[0] == urllib.parse.urldefrag(base)[0]:
        return None
    parts = urllib.parse.urlsplit(target)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    # The page chooses the address, so it must not lead into the runner's own network
    ips = resolve(parts.hostname)
    return target if ips and all(safe_net.is_public(ip) for ip in ips) else None


def follow_page_redirects(status, final, page):
    """fetch()'s result after the redirects its page does by itself (see page_redirect())."""
    for _ in range(MAX_PAGE_REDIRECTS):
        target = page_redirect(page, final) if status and status < 400 else None
        if not target:
            break
        there = fetch(target, error_body=True)
        here = (urllib.parse.urlsplit(final).hostname or "").lower()
        if not there[0] or (there[0] >= 400 and not leads_elsewhere(here, there[1])):
            break  # a broken address on the same website: probably no redirect after all
        status, final, page = there
    return status, final, page


def leads_elsewhere(host, final):
    """Did the address host lead to another website (final: where it ended up)?"""
    there = (urllib.parse.urlsplit(final).hostname or "").lower()
    if platform_of(host):
        return there != host
    return registrable(there) != registrable(host)


def is_official(url):
    return describe_host(url) in OFFICIAL_DOWNLOADS and describe_host(url) != "github.com"


def visitor_threats(host, final, page, names_project, lookalike=False):
    """site_threats() of the page that the address host shows or leads to (final)."""
    if not leads_elsewhere(host, final):
        return site_threats(page, final, lookalike)
    if is_official(final):
        return []
    if not page and BIN_EXT.search(urllib.parse.urlsplit(final).path):  # it leads straight to a file
        return hosted_malware({final}, final, [], lookalike)
    threats = site_threats(page, final, lookalike and names_project)
    if names_project:
        return threats
    # Somebody else's ordinary sign-in or checkout page isn't phishing: about_target() says what it asks for
    ordinary = tuple(ATTACKS[kind][0] for kind in ("credentials", "card"))
    return [t for t in threats if not t.startswith(ordinary)]


def about_target(status, final, page, names_project, threats, sale):
    """What the website a lookalike redirects to does, in a few words for the tracker issue."""
    path = urllib.parse.urlsplit(final).path
    if threats:
        does = f"attacks visitors: {', '.join(attack_names(threats))}"
    elif is_official(final):
        does = "an official page"
    elif sale:
        does = "a page that offers domains for sale or parks them"
    elif CHALLENGE_PAGE.search(page) or (status and status >= 400):
        does = f"couldn't be checked (HTTP {status})"
    elif not page and BIN_EXT.search(path):
        does = f"starts a download ({os.path.basename(path)[:60]})"
    elif not page:
        does = "a file or an empty page, which couldn't be checked"
    elif names_project:
        downloads = sorted({describe_host(u) for u in download_links(page, final)})
        does = "a page about the project" + (f" with downloads from {', '.join(downloads[:3])}" if downloads else "")
    else:
        asks = [what for field, what in ((PASSWORD_FIELD, "a password"), (CARD_FIELD, "card details")) if field.search(page)]
        does = "a website that doesn't name the project" + (f" and asks for {' and '.join(asks)}" if asks else "")
    # Without www., which GitHub would turn into a link
    return {"to": describe_host(final).removeprefix("www."), "does": does}


def redirect_note(r):
    """"redirects to <site>: <what it does>" for a checked website that leads elsewhere, else ""."""
    redirect = r.get("redirect")
    return f"redirects to {redirect['to']}: {redirect['does']}" if redirect else ""


def long_name(host):
    """Is host a domain whose name is long enough to be aimed at the project, not a short name like oclp?"""
    return not platform_of(host) and registrable(host) == host and len(_flat(host.rpartition(".")[0])) >= SQUAT_MIN_LENGTH


def cybersquats(hosts, results, since):
    """results (inspect()'s, for hosts), plus the domains among hosts that somebody registered under the
    project's exact name without a page about it: parked or for sale, or without any website. Domains with
    unrelated content aren't listed: their owner uses the name for something else. Nor are unused ones
    registered before since (YYYY-MM-DD, when the project started): they can't have been aimed at it."""
    def predates(host):
        registered = rdap(host).get("registered") or ""
        if registered and registered < since:
            print(f"  {host} was registered on {registered}, before this project existed; not reported")
            return True
        return False

    results = [r for r in results
               if not ((r.get("for_sale") or (r.get("redirect") and not r["markers"])) and predates(r["host"]))]
    found = {r["host"] for r in results}
    domains = sorted(h for h in hosts if h not in found and long_name(h) and squat_type(h) == "Cybersquatting")
    with cf.ThreadPoolExecutor(max_workers=16) as ex:
        servers = dict(zip(domains, ex.map(nameservers, domains)))
    failed = sum(v is None for v in servers.values())
    registered = [d for d in domains if servers[d]]
    print(f"{len(registered)} of {len(domains)} domains with the project's exact name are registered"
          + (f" ({failed} lookups failed)" if failed else ""))
    if failed > len(domains) / 2:
        print("::warning::Most DNS lookups for cybersquatted domains failed; the check is incomplete this run.")
    for host in registered:
        ips = resolve(host)
        status, final, page = fetch(f"https://{host}/", error_body=True) if ips else (None, f"https://{host}/", "")
        if ips and not page:
            plain = fetch(f"http://{host}/", error_body=True)
            if plain[2]:
                status, final, page = plain
        sale = for_sale(final, page, servers[host])
        if not sale and (host in NO_ANSWER or (status and status < 400 and page.strip())):
            print(f"  {host} is registered, but " + ("couldn't be checked" if host in NO_ANSWER else
                                                     "shows a page that doesn't name the project") + "; not reported")
            continue
        if predates(host):
            continue
        results.append({
            "host": host, "url": final, "status": status, "ips": ips, "title": "", "markers": [],
            "download_hosts": [], "links_official": False, "for_sale": sale, "unused": True,
        })
    return results


# ------------------------------------------------------------ inspection --

def split_address(address):
    """("host", "/path/") for a watched address given as a URL or as host[/path]."""
    parts = urllib.parse.urlsplit(address if "://" in address else f"https://{address}")
    return (parts.hostname or "").lower(), parts.path or "/"


def watch_key(host, path):
    """Issue key for a watched address; "<host>#live" for a site root, as for former hosts."""
    return f"{host}{path.rstrip('/')}#live".lower()


# GitHub Pages' own error pages: the only answers that mean nothing is published at an address.
# Any other page, even one sent with HTTP 404 or saying "not found", is the owner's own page.
STOCK_PAGES_ERROR = re.compile(r"(?:site|page) not found\s*(?:&middot;|·)\s*github pages|"
                               r"there isn't a github pages site here|"
                               r"the site configured at this address does not contain the requested file", re.I)
# Vercel's own error page for an address with nothing deployed (DEPLOYMENT_NOT_FOUND, a deleted, disabled
# or paused deployment) or a path a deployment doesn't have (NOT_FOUND): the error code and a request ID
# such as iad1::abcde-1732155841167-d75fd6006841. The older design says "404: NOT_FOUND", "Code: ..." and
# "ID: ...", the one of December 2026 "404 DEPLOYMENT_NOT_FOUND" and the bare ID. Like GitHub Pages' stock
# error page, it's the host's answer, not a page of the owner's: a real 404, not a fake one.
VERCEL_ERROR_CODE = re.compile(r"\b40[34]\s*:?\s*(?:NOT_FOUND|DEPLOYMENT_(?:NOT_FOUND|DELETED|DISABLED|PAUSED|BLOCKED))\b")
VERCEL_REQUEST_ID = re.compile(r"\b(?:[a-z]{3}\d::)+[a-z0-9]+-\d{13}-[0-9a-f]{12}\b")


def stock_error_page(page):
    """Is an error page the hosting platform's own (GitHub Pages, Vercel) rather than one of the owner's?"""
    text = re.sub(r"\s+", " ", TAG.sub(" ", page))
    return bool(STOCK_PAGES_ERROR.search(page)
                or (VERCEL_ERROR_CODE.search(text) and VERCEL_REQUEST_ID.search(text)))


SAYS_NOT_FOUND = languages.pattern(languages.NOT_FOUND, re.compile(
    r"\b404\b|not found|page (?:doesn't|does not) exist|\blost\b"))


def is_fake_404(host, status, page, need_marker=False):
    """Does a page claim "not found" while it's the owner's own page (see watched_state())? So it is for an
    error status with a page that isn't the host's stock one (GitHub Pages' or Vercel's, see
    stock_error_page()) (off GitHub, only if it shows something of the
    project), and for a working page whose title or heading says "not found". With need_marker (lookalike
    candidates, not watched addresses), only pages that show something of the project count, apart from a
    custom 404 on a GitHub Pages account."""
    if not status:
        return False
    low = fold(page)
    of_project = any(m in low for m in MARKERS) or bool(OCLP_NAMES.search(low) or DOWNLOAD_EXT.search(page))
    if status >= 400:
        # Nor is a CDN's bot challenge the owner's page, and it names the address asked for: ".../OLP.app?__cf_chl_tk="
        # looks like a download of the project's
        if not page.strip() or stock_error_page(page) or blocked(status, {}, page):
            return False
        return host.endswith(".github.io") or of_project
    title = re.search(r"<title[^>]*>(.*?)</title>", page, re.I | re.S)
    heading = re.search(r"<h1[^>]*>(.*?)</h1>", page, re.I | re.S)
    shown = " ".join(TAG.sub(" ", x.group(1)) for x in (title, heading) if x)
    return bool(SAYS_NOT_FOUND.search(fold(html.unescape(shown)))) and (of_project or not need_marker)


def uncloak(url, host, need_marker=False):
    """A site that shows the default user agent a fake 404 may show real visitors something else (cloaking).
    Tries the browsers' user agents (BROWSER_USER_AGENTS), each as if coming from a search engine, and
    returns (status, final_url, html, user agent) for the first that gets a real page, or None."""
    for agent in BROWSER_USER_AGENTS:
        status, final, page, _why, _refused = _fetch_as(url, host, agent, 2_000_000, True, False)
        if status and status < 400 and page.strip() and not is_fake_404(host, status, page, need_marker):
            print(f"  {host} shows a fake 404 to the default user agent, but a real page to {agent[:60]}...")
            HOST_UA[host] = agent
            return status, final, page, agent
    return None


def watched_state(host, status, page):
    """"down", "live" or "fake404" for a watched address.

    down: no response, or an error status with GitHub Pages' stock error page (or, off GitHub,
    an error page that shows nothing of the project). fake404: a page of the owner's own that
    claims "not found", by status or by content, e.g. a custom 404.html deployed to the account:
    the site is set up and can switch content at any moment (see is_fake_404()). live: anything else."""
    if is_fake_404(host, status, page):
        return "fake404"
    if not status or status >= 400:
        confirm_down(host)
        return "down"
    return "live"


def inspect_watched(host, path, mark, repo=None, need_marker=False, report_down=False):
    """A FORMER_HOSTS, KNOWN_SITES or copycat repository address: reported whenever it serves
    a page (with need_marker, only if the page names the project). While it's down (an error
    status or no response) it's only reported with report_down, once, as an offline site
    (key <address>#down); it gets its own issue (<address>#live) when it goes live."""
    status, final, page = follow_page_redirects(*fetch(f"https://{host}{path}", error_body=True))
    state = watched_state(host, status, page)
    cloaked = uncloak(f"https://{host}{path}", host) if state == "fake404" else None
    if cloaked:
        # The fake 404 hides a real page from bots: the real page is what gets checked (status stays the
        # fake 404's, as reported)
        _real_status, final, page, _agent = cloaked
    if state == "down":
        print(f"Watched address {host}{path} is down ({status or 'no response'})")
        summary(f"- `{host}{path}` (watched" + (f", site of {repo}" if repo else "")
                + f"): down ({status or 'no response'})")
        if not report_down:
            return None
        return {
            "host": host, "url": f"https://{host}{path}", "status": status, "ips": resolve(host),
            "title": "", "markers": [mark], "download_hosts": [], "links_official": False,
            "new_registration": False, "down": True, "repo": repo,
            "key": watch_key(host, path).replace("#live", "#down"), "label": f"{host}{path.rstrip('/')}",
        }
    low = fold(page)
    names_project = any(m in low for m in MARKERS)
    threats = visitor_threats(host, final, page, names_project) if page else []
    if cloaked:
        threats.insert(0, attack("cloaking", "shows bots a fake 404 page and real visitors another page"))
    if threats:
        print(f"::warning::{host}{path}" + (f" ({repo})" if repo else "") + f" attacks its visitors: {'; '.join(threats)}")
        summary(f"- `{host}{path}` (watched): ⛔ {'; '.join(threats)}")
    elif need_marker and state == "live" and not names_project:
        print(f"  {host}{path} ({repo}) is up but doesn't name the project; not reported")
        return None
    if state == "fake404":
        print(f"Watched address {host}{path} serves its own 'not found' page (HTTP {status}): fake 404")
        summary(f"- `{host}{path}` (watched): fake 404 (HTTP {status}, the owner's own page)")
    title = re.search(r"<title[^>]*>(.*?)</title>", page, re.I | re.S)
    return {
        "fake404": state == "fake404", "threats": threats, "unchecked": bool(CHALLENGE_PAGE.search(page)),
        "host": host, "url": final, "status": status, "ips": resolve(host),
        "title": re.sub(r"\s+", " ", html.unescape(title.group(1))).strip()[:150] if title else "",
        "markers": [mark] + [m for m in MARKERS if m in low],
        "download_hosts": sorted({describe_host(u) for u in download_links(page, final)}),
        "links_official": f"github.com/{ORIGINAL}".lower() in low,
        "redirect": about_target(status, final, page, names_project, threats, False) if leads_elsewhere(host, final) else None,
        "new_registration": False, "key": watch_key(host, path),
        "label": f"{host}{path.rstrip('/')}", "repo": repo,
    }


def copycat_repos(original, our_owners=()):
    """Repositories (other than ours and allowlisted ones) that may present themselves as
    this project: REPO_QUERIES search results, and the forks of this repository (forks of forks too,
    marked in_network). our_owners are accounts whose repositories are this project's own: besides
    this repository's owner, in a fork the owners of its parent and of the original repository,
    so a fork's watch doesn't report the official project (e.g. its bridgepatcher.github.io website)."""
    owners = {original.split("/")[0].lower()} | {o.lower() for o in our_owners if o}
    repos = {}
    for q in REPO_QUERIES:
        _, data, _ = request("GET", f"/search/repositories?q={urllib.parse.quote(q)}&per_page=100")
        time.sleep(2.2)  # search API allows 30 requests per minute
        for item in (data or {}).get("items", []):
            repos.setdefault(item["full_name"].lower(), item)
    todo, walked = ([original] if CHECK_FORKS else []), set()
    while todo:
        for item in paginate(f"/repos/{todo.pop(0)}/forks?per_page=100&sort=newest"):
            key = item["full_name"].lower()
            if key in walked:
                continue
            walked.add(key)
            repos.setdefault(key, item)["in_network"] = True  # see deceives()
            if item.get("forks_count"):
                todo.append(item["full_name"])
    repos = {k: r for k, r in repos.items()
             if r["owner"]["login"].lower() not in owners and k not in ALLOWLIST_REPOS}
    for r in repos.values():
        # Forks of our other repositories (e.g. of the website) count as our own forks (see judged_as_fork())
        if r.get("fork") and not r.get("in_network") and fork_of_own_repo(get(f"/repos/{r['full_name']}") or {}, owners):
            r["in_network"] = True
    return repos


def copycat_sites(repos, site_host):
    """{(host, path): (repo, own_pages)} for the websites copycat repositories point to: the
    homepage link and, if Pages is on, <owner>.github.io/<repo>/. own_pages is True for a repo's
    own Pages address, which counts whatever it shows; other homepages only count if they name
    the project (a fork's owner may link a personal site). Forks copy their parent's homepage
    link, so an address is credited to the repo whose own Pages address it is."""
    own_sites, links = {}, {}
    for full, r in sorted(repos.items()):
        owner, name = r["owner"]["login"].lower(), r["name"]
        pages = f"{owner}.github.io"
        if allowed(pages, site_host):
            continue  # an allowlisted address (e.g. the official bridgepatcher.github.io) is never a copycat's
        own = (pages, "/") if name.lower() == pages else (pages, f"/{name}/")
        home = (r.get("homepage") or "").strip()
        if home:
            host, path = split_address(home)
            if host and not allowed(host, site_host) and host not in ("github.com", "www.github.com"):
                if host == pages and path.rstrip("/").lower() == own[1].rstrip("/").lower():
                    own_sites[own] = (r["full_name"], True)
                else:
                    links.setdefault((host, path), (r["full_name"], False))
        if r.get("has_pages"):
            own_sites[own] = (r["full_name"], True)
    sites = dict(own_sites)
    for (host, path), v in links.items():
        if (host, path.lower()) not in {(h, p.lower()) for h, p in sites}:
            # Another account's GitHub Pages project address counts as that repo's own site
            sites[(host, path)] = (v[0], host.endswith(".github.io") and path.strip("/") != "")
    return sites


def judged_as_fork(repo):
    """Is a copycat repository's website only listed when it deceives (see deceives())? So it is for
    this project's own forks (forks of its other repositories, e.g. the website, too, see
    copycat_repos()), and for forks of other repositories not named after this project
    (found for a mention in their description or README): GitHub shows what they were forked from.
    Forks of other repositories named after it (e.g. a fork of Dortania's repository renamed
    "BridgePatcher") are typosquats, whose website is listed whatever it shows."""
    named = contains_name(repo.get("name") or "", [ORIGINAL.split("/")[1]] + FORMER_NAMES)
    return bool(repo.get("fork")) and (repo.get("in_network") or not named)


def only_mentions(repo):
    """Is a copycat repository a project of its own that only mentions this one? So it is for repositories
    that are neither forks nor named after this project, found for a mention in their description or
    README (e.g. cook0001/T2TahoeFixup, a kext that BridgePatcher ships, or cook0001/PatchCraft-Diagnostics,
    which BridgePatcher's diagnostics collector is based on). Their websites name the project because
    they work with it, so like forks' websites they're only listed when they deceive (see deceives())
    or present themselves as this project (see claims_project())."""
    return not repo.get("fork") and not contains_name(repo.get("name") or "", [ORIGINAL.split("/")[1]] + FORMER_NAMES)


def claims_project(r):
    """Does a website (r: inspect_watched()'s result) present itself as this project, naming it in its title?"""
    title = fold(r.get("title") or "")
    return any(m in title for m in MARKERS)


def deceives(r, repo, host):
    """Does the website of a fork (r: inspect_watched()'s result) deceive: does it serve a fake 404, harm
    its visitors (ClickFix, phishing or malware, see site_threats()), or do its download links lead to
    someone else (see fork_downloads())?"""
    return bool(r.get("fake404") or r.get("threats")
                or (not r.get("down") and fork_downloads(r, repo, host)[0]))


def link_target(url, base):
    """Absolute URL of a link, or None for in-page, mail and script-only links."""
    url = html.unescape(url).strip()
    if not url or url.lower().startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
        return None
    return urllib.parse.urljoin(base, url)


def describe_host(url):
    """Where a link leads: its host, plus the account for GitHub links."""
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "?").lower()
    if host in ("github.com", "www.github.com"):
        owner = parts.path.strip("/").split("/")[0]
        return f"github.com/{owner}" if owner else "github.com"
    return host


def download_links(page, base):
    """URLs of the links and buttons on a page that offer a download.

    A link counts if it points at an installer file, carries the `download`
    attribute, leads to a releases/download page, or is labelled as a download
    ("Download macOS", an icon with alt="Download", class="btn-download", ...),
    wherever it points to, GitHub included."""
    found = set()
    for _tag, attrs, inner in CLICKABLE.findall(page):
        urls = [u for _q, u in URL_ATTR.findall(attrs)] + JS_URL.findall(html.unescape(attrs))
        urls = [u for u in (link_target(u, base) for u in urls) if u]
        if not urls:
            continue
        label = " ".join([TAG.sub(" ", inner)] + [v for _q, v in LABEL_ATTR.findall(attrs + " " + inner)])
        labelled = bool(DOWNLOAD_WORDS.search(fold(html.unescape(label))) or DOWNLOAD_ATTR.search(attrs))
        for u in urls:
            if labelled or DOWNLOAD_EXT.search(u) or DOWNLOAD_PATH.search(urllib.parse.urlsplit(u).path):
                found.add(u)
    # Anything else on the page that points straight at an installer file
    for _q, u in URL_ATTR.findall(page):
        u = link_target(u, base)
        if u and DOWNLOAD_EXT.search(u):
            found.add(u)
    return found


# login -> whether it's a GitHub user account (see github_owner())
_GITHUB_USERS = {}


def github_owner(host, repo=None):
    """The GitHub user account behind a website, when it's known: the owner of the repository it's
    published from (repo: owner/name), the account of a *.github.io address, or the account a custom
    domain points to with a CNAME to <account>.github.io. Organizations aren't returned (mentioning one
    notifies nobody in particular), nor this project's own accounts. "" when it isn't known."""
    login = ""
    if repo:
        login = repo.split("/")[0]
    elif host.endswith(".github.io"):
        login = host[: -len(".github.io")].split(".")[-1]
    else:
        try:
            canonical, _aliases, _ips = socket.gethostbyname_ex(host)
        except (OSError, UnicodeError):
            canonical = ""
        if canonical.lower().endswith(".github.io"):
            login = canonical[: -len(".github.io")].split(".")[-1]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", login or ""):
        return ""
    if login.lower() in {ORIGINAL.split("/")[0].lower(), "dortania", "bridgepatcher"}:
        return ""
    if login.lower() not in _GITHUB_USERS:
        user = get(f"/users/{login}") or {}
        _GITHUB_USERS[login.lower()] = user.get("login") if user.get("type") == "User" else ""
    return _GITHUB_USERS[login.lower()] or ""


# ------------------------------------------- what a site does to visitors --
# site_threats() looks for what a website does to the people who visit it, beyond pretending to be
# this project. Only clear signs count, since a listed fork is publicly called malicious:
# ClickFix: a fake check ("Verify you are human") or fix that puts a command on the clipboard and tells
# the visitor to run it (Win+R, Terminal), so the visitor installs the malware themselves
CLIPBOARD_WRITE = re.compile(r"navigator\.clipboard\.write(?:Text)?\s*\(|clipboardData\.setData\s*\("
                             r"|execCommand\(\s*['\"]copy['\"]", re.I)
SHELL_PAYLOAD = re.compile(
    r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,300}?(?:\s-(?:e|ec|enc|encodedcommand)\s|\s-w(?:indowstyle)?\s+h"
    r"|\biex\b|invoke-expression|invoke-webrequest|\biwr\b|\birm\b|downloadstring|downloadfile|start-process)"
    r"|\bmshta(?:\.exe)?\s+['\"]?(?:https?:|vbscript:|javascript:)"
    r"|\b(?:curl|wget)\b[^\n|;]{0,300}\|\s*(?:sudo\s+)?(?:/bin/)?(?:ba|z)?sh\b"
    r"|\bbase64\s+(?:-d|-D|--decode)\b[^\n]{0,200}\|\s*(?:sudo\s+)?(?:/bin/)?(?:ba|z)?sh\b"
    r"|\bosascript\s+-e\b|\bcmd(?:\.exe)?\s+/c\b[^\n]{0,200}?(?:https?:|\\\\)"
    r"|\b(?:rundll32|regsvr32)(?:\.exe)?\s+\S*(?:https?:|\\\\)|\bcertutil(?:\.exe)?\s+-urlcache\b"
    r"|\bbitsadmin(?:\.exe)?\s+/transfer\b|\bconhost(?:\.exe)?\s+--headless\b", re.I)
# The visible instructions of a fake check: a human check, and keys that run what's on the clipboard
HUMAN_CHECK = re.compile(r"verify (?:that )?you(?:'re| are) (?:a )?human|i(?:'m| am) not a robot|human verification"
                         r"|captcha|verification (?:id|code|step)", re.I)
RUN_KEYS = re.compile(r"(?:win(?:dows)?(?: key)?|⊞)\s*\+\s*r\b|(?:win(?:dows)?(?: key)?|⊞)\s*\+\s*x\b"
                      r"|(?:ctrl|cmd|command|⌘)\s*\+\s*v\b|open (?:the )?terminal|paste (?:it )?(?:in|into) (?:the )?terminal",
                      re.I)
# The same in other languages. "captcha" isn't in it: with it, a guide that says to open Terminal, on a page that
# uses a CAPTCHA somewhere, would count. "Windows key" is told by its place: one word between "Windows" and "+ R"
HUMAN_CHECK_WORDS = languages.pattern(languages.HUMAN_CHECK)
RUN_WORDS = languages.pattern(languages.RUN_COMMAND, re.compile(
    RUN_KEYS.pattern + r"|\bwin(?:dows)?[\s-]?(?!ctrl|strg|shift|alt)\w{1,10}\s*\+\s*[rx]\b"))
ATOB_LITERAL = re.compile(r"atob\(\s*(['\"`])([A-Za-z0-9+/=\s]{16,})\1\s*\)")
# Phishing: a password, card or wallet recovery phrase asked for on a page that only documents a patcher,
# or form data sent to a Telegram bot or Discord webhook
PASSWORD_FIELD = re.compile(r"<input\b[^>]*\btype\s*=\s*['\"]?password\b", re.I)
CARD_FIELD = re.compile(r"<input\b[^>]*\bautocomplete\s*=\s*['\"]?cc-(?:number|csc)\b", re.I)
SEED_WORDS = languages.pattern(languages.WALLET_PHRASE, re.compile(
    r"(?:seed|recovery|secret|mnemonic) phrase|private key|(?:12|24)[- ]word"))
TEXT_FIELD = re.compile(r"<(?:input|textarea)\b", re.I)
EXFIL = re.compile(r"api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks/", re.I)
# Malware: Windows or script executables offered on a site of a macOS app, downloads behind an archive
# password (which keeps virus scanners out), fake browser updates, script loaders that hide what they
# run, and in-browser cryptominers
RISKY_EXT = re.compile(r"\.(exe|scr|msi|bat|cmd|ps1|vbs|vbe|hta|lnk|jar|wsf|apk)(?:\?|#|$)", re.I)
RISKY_EXT_OK = ("apple.com", "microsoft.com", "windowsupdate.com", "python.org", "git-scm.com")
ARCHIVE_PASSWORD = languages.pattern(languages.ARCHIVE_PASSWORD, re.compile(
                              r"(?:archive|zip|rar|7z|file|download|extract(?:ion)?|unzip)\s*(?:password|pass|pwd?)\s*[:=]"
                              r"|password\s+(?:for|to) (?:the )?(?:archive|zip|rar|7z|file|download)"))
FAKE_UPDATE = languages.pattern(languages.FAKE_UPDATE, re.compile(
                         r"(?:your )?(?:browser|chrome|safari|firefox|edge|flash player) (?:is )?(?:out of date|outdated"
                         r"|needs (?:an )?update)|update (?:your )?(?:browser|chrome|safari|firefox) to (?:continue|view)"))
OBFUSCATED_LOADER = re.compile(r"eval\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\("
                               r"|eval\(function\(p,a,c,k,e,[rd]\)|document\.write\(\s*unescape\(", re.I)
CRYPTOMINER = re.compile(r"coinhive\.min\.js|new\s+CoinHive\.|cryptonight\.wasm|webminepool\.com|minero\.cc"
                         r"|coinimp\.com|crypto-loot\.com", re.I)
SCRIPT_SRC = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*(["']?)([^"'\s>]+)\1""", re.I)
IFRAME_SRC = re.compile(r"""<iframe\b[^>]*\bsrc\s*=\s*(["']?)([^"'\s>]+)\1""", re.I)
DYNAMIC_SCRIPT_SRC = re.compile(
    r"""createElement\(\s*['"]script['"]\s*\)[\s\S]{0,250}?\.src\s*=\s*['"]((?:https?:)?//[^'"\s<>]+)['"]"""
    r"""|\.src\s*=\s*['"]((?:https?:)?//[^'"\s<>]+)['"][\s\S]{0,250}?createElement\(\s*['"]script['"]\s*\)""",
    re.I,
)
# Analytics and library CDNs skipped when budgeting MAX_SCRIPTS so third-party ad/malvertising
# loaders aren't crowded out by benign boilerplate scripts
BENIGN_SCRIPT_HOSTS = (
    "googletagmanager.com", "google-analytics.com", "googlesyndication.com", "doubleclick.net",
    "ajax.googleapis.com", "fonts.googleapis.com", "cdnjs.cloudflare.com", "cdn.jsdelivr.net",
    "unpkg.com", "code.jquery.com", "static.cloudflareinsights.com",
)
# Anti-adblock rotating zone loaders (Monetag / PropellerAds): pair a numeric zone ID with a
# cross-origin tag.min.js / vignette.min.js / ntfc.php / 400|401/<id> script on rotating domains
MONETAG_ZONE_LOADER = re.compile(
    r"""(?:\bdataset\.zone\s*=\s*['"]?\d{5,}['"]?|\bdata-zone\s*=\s*['"]?\d{5,}['"]?)"""
    r"""[\s\S]{0,200}?(?:(?:https?:)?//[^'"\s<>]{1,1000}/(?:(?:tag|vignette)\.min\.js|ntfc\.php|40[01]/\d{5,}))"""
    r"""|(?:(?:https?:)?//[^'"\s<>]{1,1000}/(?:(?:tag|vignette)\.min\.js|ntfc\.php|40[01]/\d{5,}))"""
    r"""[\s\S]{0,200}?(?:\bdataset\.zone\s*=\s*['"]?\d{5,}['"]?|\bdata-zone\s*=\s*['"]?\d{5,}['"]?)""",
    re.I,
)
# Anti-sandbox malvertising loaders (e.g. AdMaven CloudFront tags) probe passive Google/YouTube/Facebook
# login sessions via favicon redirects so ClickFix/popunders only fire for real users, not scanners
SESSION_PROBE = re.compile(
    r"accounts\.google\.com/ServiceLogin\?[^\s'\"]*passive=true[^\s'\"]*favicon\.ico"
    r"|facebook\.com/login\.php\?[^\s'\"]*favicon\.ico",
    re.I,
)
POPUNDER_EVASION = re.compile(r"\bpopunder\b|FingerprintJS|unlock_content_click", re.I)
MAX_SCRIPTS = 8


# The kinds of cyberattack site_threats() names, with their MITRE ATT&CK technique
ATTACKS = {
    "clickfix": ("ClickFix (malicious copy and paste)", "T1204.004"),
    "credentials": ("Credential phishing", "T1598"),
    "card": ("Payment card phishing", "T1598"),
    "wallet": ("Crypto wallet phishing", "T1598"),
    "exfiltration": ("Data theft over a web service", "T1567"),
    "malicious_file": ("Malware distribution", "T1204.002"),
    "malware": ("Malware distribution", "T1204.002"),
    "altered_build": ("Altered installer (not an official build)", "T1036.005"),
    "evasion": ("Scanner evasion (encrypted download)", "T1027"),
    "fake_update": ("Fake browser update (drive-by)", "T1189"),
    "malvertising": ("Malvertising (popunder / click-hijack ads)", "T1189"),
    # Ads on the site that pass for its own download button; ATT&CK only covers buying such ads
    "fake_download_ad": ("Malvertising (fake download ads)", None),
    "obfuscation": ("Obfuscated script loader", "T1027"),
    "cryptojacking": ("Cryptojacking", "T1496"),
    # Showing scanners and bots something else than visitors; ATT&CK has no technique of its own for it
    "cloaking": ("Cloaking (fake 404 for bots)", None),
}


def attack(kind, detail):
    """A site_threats() finding: the kind of attack, its ATT&CK technique and what the site does."""
    name, technique = ATTACKS[kind]
    return f"{name}{f' [{technique}]' if technique else ''}: {detail}"


def attack_names(threats):
    """The kinds of attack in site_threats() findings, each once, in order."""
    return list(dict.fromkeys(re.split(r" \[|: ", t, maxsplit=1)[0] for t in threats))


# ------------------------------------------------- what malware a site hosts --
# Files a harmful site offers (its installer and executable links, and the script a ClickFix command
# downloads) are downloaded into a private temp folder and scanned with ClamAV, which names the malware.
# They're only read, never opened or run. A lookalike's copy of an official installer is also compared with
# the official releases (altered_build()), as ClamAV doesn't know every tampered build. At most SITE_MALWARE_SCANS sites per run, SITE_MALWARE_FILES
# files per site, each up to SITE_MALWARE_MAX_MB; the rest of the run goes on without them.
SITE_MALWARE_SCANS = [int(os.environ.get("SITE_MALWARE_SCANS", "5"))]
SITE_MALWARE_FILES = int(os.environ.get("SITE_MALWARE_FILES", "3"))
SITE_MALWARE_MAX = int(os.environ.get("SITE_MALWARE_MAX_MB", "1200")) * 1024 * 1024
# The official installers are up to about 1 GB, so one site at a time: the runner's disk couldn't hold several
SITE_MALWARE_LOCK = threading.Lock()
# How many pages behind a lookalike's download links are searched for the files it hosts
SITE_DOWNLOAD_PAGES = 3
# How many download links that don't name a file are followed to see if they lead to one
SITE_LINK_PROBES = 6
# Links without a file name in them that turned out to lead to a file (offered_downloads())
FILE_LINKS = set()
# What the scan of the files a website offers showed (hosted_malware()): the page's address -> a note for the
# tracker issue, and the files' addresses -> (findings, note), as several lookalikes can share the same files
SCAN_NOTES, SCANNED_FILES = {}, {}
# The projects whose release files lookalikes copy
OFFICIAL_BUILDS = ("dortania/OpenCore-Legacy-Patcher", "bridgepatcher/BridgePatcher")
# How a real installer of each type starts: anything else (e.g. an error page) isn't compared
INSTALLER_MAGIC = {".pkg": b"xar!", ".zip": b"PK\x03\x04"}
URL_IN_COMMAND = re.compile(r"https://[^\s'\"`|;)]+", re.I)
# ClamAV names malware Platform.Category.Family-ID-Revision (Osx.Trojan.Amos-1234-0): the category says
# what kind it is, and well-known families say more
MALWARE_CATEGORIES = {
    "trojan": "trojan", "ransomware": "ransomware", "coinminer": "cryptominer", "miner": "cryptominer",
    "downloader": "downloader", "dropper": "dropper", "backdoor": "backdoor", "spyware": "spyware",
    "infostealer": "infostealer", "keylogger": "keylogger", "worm": "worm", "virus": "virus",
    "exploit": "exploit", "adware": "adware", "rootkit": "rootkit", "phishing": "phishing page",
    "packed": "packed executable", "pua": "potentially unwanted app", "malware": "malware",
}
MALWARE_FAMILIES = {
    "infostealer": ("amos", "atomic", "poseidon", "banshee", "cthulhu", "cuckoo", "realst", "lumma", "redline",
                    "vidar", "raccoon", "stealc", "rhadamanthys", "metastealer", "macsync", "odyssey"),
    "remote access trojan": ("asyncrat", "njrat", "remcos", "quasar", "dcrat", "netsupport", "darkgate"),
    "loader": ("smokeloader", "hijackloader", "gootloader", "socgholish", "latrodectus", "bumblebee"),
}


def malware_kind(signature):
    """What kind of malware a ClamAV signature name stands for, e.g. "infostealer (Amos)"."""
    parts = signature.split(".")
    category = parts[1].lower() if len(parts) > 2 else ""
    family = re.sub(r"-\d+(?:-\d+)?$", "", parts[-1]) if len(parts) > 1 else signature
    kind = next((k for k, names in MALWARE_FAMILIES.items() if family.lower().startswith(names)), None)
    kind = kind or MALWARE_CATEGORIES.get(category, "malware")
    platform = {"osx": "macOS", "macos": "macOS", "win": "Windows", "unix": "Linux/Unix", "multios": "any OS",
                "html": "web page", "js": "JavaScript", "doc": "document", "pdf": "PDF"}.get(parts[0].lower(), "")
    return f"{kind} ({family}{', ' + platform if platform else ''})"


# How long one file may take to download (seconds)
DOWNLOAD_DEADLINE = 900


def _download_for_scan(url, folder, n):
    """Download url into folder for the malware scan, without opening it. Returns the path or None."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        return None
    name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(parts.path) or "download")[:80]
    path = os.path.join(folder, f"{n}-{name}")
    host = parts.hostname.lower()
    req = urllib.request.Request(url, headers={"User-Agent": HOST_UA.get(host, UA)})
    try:
        with safe_net.open_url(req, timeout=60, deadline=DOWNLOAD_DEADLINE) as r, open(path, "wb") as f:
            size, expected = 0, r.headers.get("Content-Length")
            while chunk := r.read(1024 * 1024):
                size += len(chunk)
                if size > SITE_MALWARE_MAX:
                    print(f"  {url}: bigger than {SITE_MALWARE_MAX // (1024 * 1024)} MB, not scanned")
                    return None
                f.write(chunk)
            if not size:
                raise ValueError("it's empty")
            if expected and int(expected) != size:  # urllib doesn't report a download that was cut off
                raise ValueError(f"only {size} of {expected} bytes")
    except (OSError, http.client.HTTPException, ValueError) as e:
        print(f"  {url}: couldn't download it for the malware scan ({e})")
        return None
    return path


@functools.lru_cache(maxsize=1)
def official_files():
    """The files of every official release (OFFICIAL_BUILDS): name -> [(size, SHA-256 or None)], as GitHub
    lists them. None if they can't all be read: then no file is judged by them."""
    files = {}
    for repo in OFFICIAL_BUILDS:
        page = 1
        while True:
            rels = get(f"/repos/{repo}/releases?per_page=100&page={page}")
            if rels is None or (page == 1 and not rels):
                print(f"::warning::Couldn't read the releases of {repo}; installers aren't compared with them")
                return None
            for asset in (a for rel in rels for a in rel.get("assets") or []):
                digest = (asset.get("digest") or "").lower()
                files.setdefault(asset["name"].lower(), []).append(
                    (asset["size"], digest[len("sha256:"):] if digest.startswith("sha256:") else None))
            if len(rels) < 100:
                break
            page += 1
    return files


def altered_build(path, url):
    """Is the file at path, which a lookalike offers at url, named like an official installer without being
    one? Returns the reason, "" if it's identical to an official one, or None if it isn't judged:
    files on GitHub (a fork's own builds), ones that aren't an installer, and ones as big as an official file GitHub has no checksum for (releases before mid-2025)."""
    parts = urllib.parse.urlsplit(url)
    name = os.path.basename(urllib.parse.unquote(parts.path))
    magic = INSTALLER_MAGIC.get(os.path.splitext(name)[1].lower())
    if not magic or host_in((parts.hostname or "").lower(), ("github.com", "githubusercontent.com")):
        return None
    with open(path, "rb") as f:
        if f.read(len(magic)) != magic:
            return None
        f.seek(0)
        sha256 = hashlib.file_digest(f, "sha256").hexdigest()
    official = (official_files() or {}).get(name.lower())
    if not official:
        return None
    if any(sha256 == known for _size, known in official):
        print(f"  {url} is identical to an official release file")
        return ""
    if any(known is None and size == os.path.getsize(path) for size, known in official):
        print(f"  {url} can't be compared: GitHub has no checksum for an official file of the same size")
        return None
    return f"its {name} matches no official release (SHA-256 {sha256})"


def offered_downloads(page, base, follow=False):
    """The download_links() of a page. With follow, also those of up to SITE_DOWNLOAD_PAGES pages of the same
    website they lead to: many sites only link the file itself on a separate download page. Links that don't
    show it (no file name, a redirect to another host) but lead to a file are added too (see FILE_LINKS)."""
    links = download_links(page, base)
    if not follow:
        return links
    here = urllib.parse.urldefrag(base)[0]
    host = (urllib.parse.urlsplit(base).hostname or "").lower()
    pages = sorted({urllib.parse.urldefrag(u)[0] for u in links
                    if (urllib.parse.urlsplit(u).hostname or "").lower() == host
                    and not BIN_EXT.search(urllib.parse.urlsplit(u).path)
                    and not RISKY_EXT.search(urllib.parse.urlsplit(u).path)} - {here})
    for url in pages[:SITE_DOWNLOAD_PAGES]:
        status, final, text = fetch(url)
        if text:
            links = links | download_links(text, final)
        elif status == 200:
            FILE_LINKS.add(final)
            links = links | {final}
    unclear = sorted(u for u in links if not is_file_link(u) and urllib.parse.urldefrag(u)[0] not in {here, *pages}
                     and not host_in((urllib.parse.urlsplit(u).hostname or "").lower(), OFFICIAL_DOWNLOADS))
    for url in unclear[:SITE_LINK_PROBES]:
        status, final, text = fetch(url)
        if status == 200 and not text and not host_in((urllib.parse.urlsplit(final).hostname or "").lower(),
                                                      ("github.com", "githubusercontent.com")):
            FILE_LINKS.add(final)
            links = links | {final}
    return links


def is_file_link(url):
    """Does url lead straight to an installer, archive or executable?"""
    path = urllib.parse.urlsplit(url).path
    return bool(DOWNLOAD_EXT.search(url) or RISKY_EXT.search(path) or BIN_EXT.search(path) or url in FILE_LINKS)


def hosted_malware(offered, base, scripts, lookalike=False):
    """The malware a harmful site hosts, as site_threats() findings: ClamAV's verdict on the files it offers
    (offered: its download links) and the script its ClickFix command downloads, and for a lookalike, copies of
    official installers that were altered. Empty when nothing is found or nothing could be scanned; what was
    scanned is noted in SCAN_NOTES."""
    # Links that name their file come first
    urls = [u for u in sorted(offered, key=lambda u: (u in FILE_LINKS, u))
            if is_file_link(u) and describe_host(u).lower() not in OFFICIAL_DOWNLOADS]
    for text in scripts:
        for m in CLIPBOARD_WRITE.finditer(text):
            near = text[max(0, m.start() - 1500): m.end() + 1500]
            near += "\n" + _decoded_atob(near)
            urls += [u for c in SHELL_PAYLOAD.finditer(near) for u in URL_IN_COMMAND.findall(near[c.start():c.start() + 400])]
    urls = list(dict.fromkeys(urls))[:SITE_MALWARE_FILES]
    if not urls:
        return []
    with SITE_MALWARE_LOCK:
        key = (tuple(urls), lookalike)
        if key not in SCANNED_FILES:
            if SITE_MALWARE_SCANS[0] <= 0:
                print(f"  the files of {base} weren't scanned: SITE_MALWARE_SCANS is used up")
                SCAN_NOTES[base] = "not scanned in this run"
                return []
            SITE_MALWARE_SCANS[0] -= 1
            SCANNED_FILES[key] = _scan_files(urls, base, lookalike)
        found, SCAN_NOTES[base] = SCANNED_FILES[key]
        return list(found)


def _scan_files(urls, base, lookalike):
    """hosted_malware()'s findings in the files at urls, and its note about the scan."""
    import lookalike_malware  # only needed here; it imports release_assets
    found, hits, identical, scanned = [], [], 0, True
    folder = tempfile.mkdtemp(prefix="site-malware-")
    try:
        names = {}
        for n, url in enumerate(urls):
            path = _download_for_scan(url, folder, n)
            if path:
                names[os.path.basename(path)] = url
                altered = altered_build(path, url) if lookalike else None
                identical += altered == ""
                if altered:
                    found.append(attack("altered_build", f"{altered}, downloaded from {describe_host(url)}"))
        if not names:
            return [], "couldn't be downloaded for the malware scan"
        try:
            hits = lookalike_malware.clamav_findings(folder)
        except lookalike_malware.ScanError as e:
            print(f"::warning::Couldn't scan the files of {base} for malware: {e}")
            scanned = False
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    for hit in hits:
        file, _sep, signature = hit.rpartition(": ")
        source = names.get(file.split("/")[0], file)
        found.append(attack("malware", f"hosts {malware_kind(signature)} (ClamAV: {signature}), "
                                       f"downloaded from {describe_host(source)}"))
    note = [f"{len(names)} of {len(urls)} checked"]
    if identical:
        note.append(f"{identical} identical to official release files")
    if not scanned:
        note.append("malware scan failed")
    elif not hits:
        note.append("ClamAV found no malware")
    return list(dict.fromkeys(found)), ", ".join(note)


def site_notes(r):
    """What a website's Status column adds to its state (r: inspect()'s result): what misleads its visitors
    (SEEN_MISLEADING), and what the scan of the files it offers showed (SCAN_NOTES)."""
    notes = [f"{MISLEADS}: {'; '.join(r['misleading'])}"] if r.get("misleading") else []
    if r.get("scan_note"):
        notes.append(f"🔍 downloads from unofficial sources: {r['scan_note']}")
    return "".join(f" · {note}" for note in notes)


def _decoded_atob(text):
    """The base64 strings a script decodes with atob(), decoded: ClickFix pages hide their command so."""
    out = []
    for _q, b64 in ATOB_LITERAL.findall(text):
        try:
            out.append(base64.b64decode(re.sub(r"\s+", "", b64) + "==", validate=False).decode("utf-8", "replace"))
        except (ValueError, UnicodeError):
            pass
    return "\n".join(out)


def _clipboard_payload(text):
    """A shell command placed near a clipboard write in a script (text), or None."""
    for m in CLIPBOARD_WRITE.finditer(text):
        near = text[max(0, m.start() - 1500): m.end() + 1500]
        near += "\n" + _decoded_atob(near)
        hit = SHELL_PAYLOAD.search(near.replace("\\n", "\n").replace("\\\\", "\\"))
        if hit:
            # Only the program it starts: the command's addresses don't go into the public issue
            return re.match(r"\W*(\w[\w.-]*)", hit.group(0)).group(1).lower()
    return None


def _extract_script_urls(page, base):
    """Static <script src=...> and dynamic createElement('script') URLs on a page, in order."""
    srcs = []

    def _add(raw):
        url = link_target(raw, base)
        if url and url.lower().startswith(("http://", "https://")) and url not in srcs:
            srcs.append(url)

    for _q, src in SCRIPT_SRC.findall(page):
        _add(src)
    for inline in re.findall(r"<script\b[^>]*>(.*?)</script\s*>", page, re.I | re.S):
        for a, b in DYNAMIC_SCRIPT_SRC.findall(inline):
            _add(a or b)
    return srcs


def site_scripts(page, base):
    """The texts of the scripts a page runs: its inline scripts, and up to MAX_SCRIPTS of the files it loads.
    Cross-origin scripts (excluding benign analytics/library CDNs) are fetched ahead of same-origin
    theme/framework scripts so third-party malvertising or ClickFix loaders aren't crowded out."""
    texts = re.findall(r"<script\b[^>]*>(.*?)</script\s*>", page, re.I | re.S)
    base_domain = registrable((urllib.parse.urlsplit(base).hostname or "").lower())
    cross_origin, same_origin = [], []
    for url in _extract_script_urls(page, base):
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        if not host or host_in(host, BENIGN_SCRIPT_HOSTS):
            continue
        if base_domain and registrable(host) != base_domain:
            cross_origin.append(url)
        else:
            same_origin.append(url)
    for url in (cross_origin + same_origin)[:MAX_SCRIPTS]:
        _status, _final, text = fetch(url, limit=1_500_000, any_type=True)
        if text:
            texts.append(text)
    return texts


def _malvertising_finding(page, base, scripts):
    """Detect malvertising / popunder / click-hijack loaders without matching article prose."""
    embed_urls = list(_extract_script_urls(page, base))
    for _q, src in IFRAME_SRC.findall(page):
        url = link_target(src, base)
        if url and url.lower().startswith(("http://", "https://")) and url not in embed_urls:
            embed_urls.append(url)

    known = set()
    for url in embed_urls:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower()
        if not host or host_in(host, BENIGN_SCRIPT_HOSTS):
            continue
        target = f"{host}{parts.path}".lower()
        for network in MALVERTISING:
            if network in target:
                known.add(network.rstrip("."))

    has_session_popunder = any(SESSION_PROBE.search(t) and POPUNDER_EVASION.search(t) for t in scripts)
    has_zone_loader = bool(MONETAG_ZONE_LOADER.search(page) or any(MONETAG_ZONE_LOADER.search(t) for t in scripts))

    reasons = []
    if known:
        reasons.append(f"risky ad network ({', '.join(sorted(known)[:3])})")
    if has_session_popunder:
        reasons.append("fingerprinted popunder/click-hijack script probing browser login sessions")
    if has_zone_loader:
        reasons.append("rotating anti-adblock zone ad loader")
    return attack("malvertising", "; ".join(reasons)) if reasons else None


def site_threats(page, base, lookalike=False):
    """What a website (page, at base) does to its visitors: ClickFix, phishing or malware, as a list of
    findings that each name the kind of attack and its MITRE ATT&CK technique (see attack()), and, for
    the malware a harmful site hosts, its kind and ClamAV's name for it (see hosted_malware()). Empty when
    nothing is found. Nothing on the page is run: its HTML and scripts are only read. With lookalike (a site
    that imitates the project by its address), the files on its download pages are checked too, and compared
    with the official ones."""
    found = []
    scripts = site_scripts(page, base)
    text = page_text(page)
    # Only commands in the scripts themselves: a docs page that shows a command next to a copy button is fine
    payload = next((p for p in map(_clipboard_payload, scripts) if p), None)
    if payload:
        found.append(attack("clickfix", f"copies a {payload} command to the clipboard for visitors to run"))
    elif ((HUMAN_CHECK.search(text) and RUN_KEYS.search(text))
          or (HUMAN_CHECK_WORDS.search(text) and RUN_WORDS.search(text))):
        found.append(attack("clickfix", "a fake human check that tells visitors to paste and run a command"))
    if PASSWORD_FIELD.search(page):
        found.append(attack("credentials", "asks for a password"))
    if CARD_FIELD.search(page):
        found.append(attack("card", "asks for card details"))
    if SEED_WORDS.search(text) and TEXT_FIELD.search(page):
        found.append(attack("wallet", "asks for a wallet recovery phrase or private key"))
    exfil = next((m.group(0) for m in map(EXFIL.search, [page] + scripts) if m), None)
    if exfil:
        found.append(attack("exfiltration", f"sends what visitors enter to a "
                                            f"{'Telegram bot' if 'telegram' in exfil.lower() else 'Discord webhook'}"))
    risky = sorted({describe_host(u) + " (" + RISKY_EXT.search(urllib.parse.urlsplit(u).path).group(1).lower() + ")"
                    for u in download_links(page, base)
                    if RISKY_EXT.search(urllib.parse.urlsplit(u).path)
                    and not host_in((urllib.parse.urlsplit(u).hostname or "").lower(), RISKY_EXT_OK)})
    if risky:
        found.append(attack("malicious_file", f"offers Windows or script executables ({', '.join(risky[:3])})"))
    if ARCHIVE_PASSWORD.search(text):
        found.append(attack("evasion", "a password-protected download (keeps virus scanners out)"))
    if FAKE_UPDATE.search(text):
        found.append(attack("fake_update", "a fake browser update"))
    malvertising = _malvertising_finding(page, base, scripts)
    if malvertising:
        found.append(malvertising)
    if any(OBFUSCATED_LOADER.search(t) for t in scripts):
        found.append(attack("obfuscation", "a script that hides what it runs (eval of encoded code)"))
    if any(CRYPTOMINER.search(t) for t in scripts + [page]):
        found.append(attack("cryptojacking", "an in-browser cryptominer"))
    offered = offered_downloads(page, base, follow=lookalike)
    if found or any(not host_in((urllib.parse.urlsplit(u).hostname or "").lower(), ("github.com",))
                    for u in offered if DOWNLOAD_EXT.search(u) or u in FILE_LINKS):
        # What malware it hosts: only for a site that's already harmful or offers installers off GitHub
        found += hosted_malware(offered, base, scripts, lookalike)
    return found


# README download links (readme_download_links()): installers, file hosts and link shorteners
BIN_EXT = re.compile(r"\.(dmg|pkg|zip|app|exe|iso|7z|rar|tgz|tar\.gz)$", re.I)
FILE_HOSTS = ("mediafire.com", "mega.nz", "mega.io", "drive.google.com", "dropbox.com", "bit.ly",
              "tinyurl.com", "t.ly", "cutt.ly", "gofile.io", "pixeldrain.com", "workupload.com",
              "sourceforge.net", "anonfiles.com", "files.fm", "1drv.ms", "is.gd", "rebrand.ly")
GITHUB_HOSTS = ("github.com", "www.github.com", "raw.githubusercontent.com")
MD_LINK = re.compile(r"\[((?:[^\[\]]|\[[^\[\]]*\])*)\]\((https?://[^)\s]+)\)")


def host_in(host, domains):
    return any(host == d or host.endswith("." + d) for d in domains)


def readme_download_links(text, full, own=(), ok_hosts=()):
    """Where the download links and buttons in a README (text, of the repository full) point, as
    describe_host() names them, apart from the repository itself, the repositories in own and the
    hosts in ok_hosts. A link counts if it points at an installer or a file host, or is labelled as
    a download ("Download macOS"), wherever it leads, GitHub included."""
    urls = set(download_links(text, f"https://github.com/{full}/blob/HEAD/"))
    for label, url in MD_LINK.findall(text):
        if DOWNLOAD_WORDS.search(fold(label)) or BIN_EXT.search(urllib.parse.urlsplit(url).path):
            urls.add(url)
    for url in re.findall(r"""(?:\]\(|href\s*=\s*["'])(https?://[^)\s"'<>]+)""", text, re.I):
        parts = urllib.parse.urlsplit(url)
        if BIN_EXT.search(parts.path) or host_in((parts.hostname or "").lower(), FILE_HOSTS):
            urls.add(url)
    own = {full.lower()} | {r.lower() for r in own}
    found = set()
    for url in urls:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower()
        if not host or host_in(host, ok_hosts):
            continue
        if host in GITHUB_HOSTS:
            repo = "/".join(parts.path.strip("/").split("/")[:2]).lower()
            if repo in own:
                continue  # the repo's own files (its releases are checked separately) or an official one
        found.add(describe_host(url))
    return sorted(found)


def registrable(host):
    """example.co.uk / example.com for a host (rough: the last two labels, three for ccTLD-style
    second levels like co.uk); github.com/owner stays as it is."""
    if "/" in host:
        return host.lower()
    labels = host.lower().split(".")
    n = 3 if len(labels) > 2 and labels[-2] in ("co", "com", "net", "org", "ac", "gov", "edu") else 2
    return ".".join(labels[-n:])


# Download links that are fine on a fork's copy of a site (fork_downloads())
OFFICIAL_DOWNLOADS = ("github.com", "github.com/dortania", "github.com/bridgepatcher",
                      "dortania.github.io", "bridgepatcher.github.io")


def fork_downloads(r, repo, host):
    """(others, own) for the website of a fork (repo: owner/name) at host (r: inspect_watched()'s
    result): the download hosts that lead to someone else (file hosts, unrelated domains, other
    GitHub accounts), which makes it deceptive, and those that offer its owner's own builds (their
    GitHub releases, a domain of theirs), which derivatives do. Official places count as neither."""
    owner = repo.split("/")[0].lower()
    final = (urllib.parse.urlsplit(r["url"]).hostname or host).lower()
    own_domains = {registrable(host), registrable(final)}

    def owners(h):
        if h in (f"github.com/{owner}", host, final):
            return True
        base = registrable(h)
        return base in own_domains or re.sub(r"[^a-z0-9]", "", owner) in re.sub(r"[^a-z0-9]", "", base.split(".")[0])

    hosts = [h for h in r["download_hosts"] if h.lower() not in OFFICIAL_DOWNLOADS]
    return ([h for h in hosts if not owners(h.lower())],
            [h for h in hosts if owners(h.lower()) and h.lower() not in (host, final)])


def allowed(host, site_host):
    return host == site_host or any(host == a or host.endswith("." + a) for a in ALLOWLIST)


def inspect(host, path):
    ips = resolve(host)
    if not ips:
        return None
    status, final, page = fetch(f"https://{host}{path}", error_body=True)
    if not page or (status >= 400 and not is_fake_404(host, status, page, need_marker=True)):
        plain = fetch(f"http://{host}{path}", error_body=True)
        if plain[2]:
            status, final, page = plain
    status, final, page = follow_page_redirects(status, final, page)
    # A domain named like the project that leads elsewhere is reported wherever it leads (see about_target())
    leads_away = bool(status) and leads_elsewhere(host, final) and long_name(host) and bool(squat_type(host))
    if not page and not leads_away:
        return None
    # A fake 404 (the owner's own "not found" page, see is_fake_404()): the site is set up and can switch
    # to real content at any moment, or shows real visitors something else (see uncloak())
    fake404 = is_fake_404(host, status, page, need_marker=True)
    cloaked = uncloak(final, host, need_marker=True) if fake404 else None
    if cloaked:
        _real_status, final, page, _agent = cloaked  # status stays the fake 404's, as reported
    elif status and status >= 400 and not fake404 and not leads_away:
        return None  # an ordinary error page
    low = fold(page)
    hits = [m for m in MARKERS if m in low]
    names_project = bool(hits)
    if not hits and fake404:
        hits = ["serves a fake 404 at a lookalike address"]
    if not hits:
        former = former_name_in_host(host)
        if not former and not leads_away:
            return None  # resolves, but doesn't present itself as this project
        hits = [f"former project name in the address ({', '.join(former)})"] if former else []
    sale = not platform_of(host) and for_sale(final, page, nameservers(registrable(host)) or ())
    if sale and not hits:
        return None  # cybersquats() lists it as parked or for sale
    title = re.search(r"<title[^>]*>(.*?)</title>", page, re.I | re.S)
    dl_hosts = sorted({describe_host(u) for u in download_links(page, final)})
    threats = visitor_threats(host, final, page, names_project, lookalike=True)
    threats += [attack(kind, seen) for h, kind, seen in SEEN_THREATS if h.lower() == host]
    if cloaked:
        threats.insert(0, attack("cloaking", "shows bots a fake 404 page and real visitors another page"))
    misleading = [seen for h, seen in SEEN_MISLEADING if h.lower() == host]
    if fake404:
        print(f"Lookalike {host}{path} serves a fake 404 (HTTP {status})" + (", hiding a real page" if cloaked else ""))
    return {
        "fake404": fake404, "threats": threats, "unchecked": bool(CHALLENGE_PAGE.search(page)),
        "misleading": misleading, "scan_note": SCAN_NOTES.get(final, ""),
        "host": host, "url": final, "status": status, "ips": ips,
        "title": re.sub(r"\s+", " ", title.group(1)).strip()[:150] if title else "",
        "markers": hits, "download_hosts": dl_hosts,
        "links_official": f"github.com/{ORIGINAL}".lower() in low, "for_sale": sale,
        "redirect": about_target(status, final, page, names_project, threats, sale) if leads_elsewhere(host, final) else None,
    }


# Registrant names that are only a privacy placeholder, not the real owner
REDACTED = re.compile(r"(?i)redact|privacy|private|protect|proxy|withheld|whois|not disclosed|"
                      r"masking|anonymi[sz]ed|gdpr|domains by|contact information|data restricted")


def rdap(host):
    """Registrar, abuse contact and registration date (best effort)."""
    domain = ".".join(host.split(".")[-2:])
    try:
        data = fetch_json(f"https://rdap.org/domain/{domain}")
    except Exception:
        return {}

    def vcard(entity, key):
        for item in (entity.get("vcardArray") or [None, []])[1]:
            if item and item[0] == key:
                return item[3]
        return None

    info = {}
    for ent in data.get("entities", []):
        if "registrant" in ent.get("roles", []):
            who = vcard(ent, "org") or vcard(ent, "fn")
            if isinstance(who, list):
                who = " ".join(str(w) for w in who if w)
            if who and not REDACTED.search(str(who)):
                info["registrant"] = str(who).strip()
        if "registrar" in ent.get("roles", []):
            info["registrar"] = vcard(ent, "fn")
            for sub in ent.get("entities", []):
                if "abuse" in sub.get("roles", []):
                    info["abuse"] = vcard(sub, "email")
    for ev in data.get("events", []):
        if ev.get("eventAction") == "registration":
            info["registered"] = ev.get("eventDate", "")[:10]
    info["nameservers"] = sorted({(ns.get("ldhName") or "").lower().rstrip(".")
                                  for ns in data.get("nameservers", []) if ns.get("ldhName")})
    return info


# --------------------------------------------------------- content farms --

def brave_search(query):
    """Result URLs for one query from the Brave Search API."""
    q = urllib.parse.urlencode({"q": query, "count": SEARCH_RESULTS, "safesearch": "off"})
    req = urllib.request.Request(f"https://api.search.brave.com/res/v1/web/search?{q}", headers={
        "Accept": "application/json", "X-Subscription-Token": BRAVE_KEY, "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.loads(r.read())
    except Exception as e:
        print(f"::warning::Web search for '{query}' failed: {e}")
        return []
    return [res.get("url") for res in (data.get("web") or {}).get("results", []) if res.get("url")]


def farm_candidates(site_host):
    """One result URL per host from the web search, minus allowlisted hosts."""
    if not SEARCH_QUERIES:
        return {}
    if not BRAVE_KEY:
        print("::notice::BRAVE_SEARCH_API_KEY not set; content-farm search skipped.")
        return {}
    urls = {}
    for query in SEARCH_QUERIES:
        for url in brave_search(query):
            host = (urllib.parse.urlsplit(url).hostname or "").lower()
            if not host or allowed(host, site_host) or any(
                    host == a or host.endswith("." + a) for a in FARM_ALLOWLIST):
                continue
            urls.setdefault(host, url)
        time.sleep(1.2)  # free plan: about one request per second
    print(f"{len(urls)} hosts from web search to check for scraped content")
    return urls


def inspect_farm(host, url):
    """A search hit counts as a content farm when it shows this project's name AND at
    least one sign of misleading users: fake Dortania branding without a disclaimer,
    ad networks, or download buttons that lead away from GitHub."""
    status, final, page = fetch(url)
    if not page:
        return None
    low = fold(page)
    hits = [m for m in MARKERS if m in low]
    if not hits:
        return None
    ads = sorted({a for a in AD_NETWORKS if a in low})
    brand_claim = "dortania" in low and not (any(d in low for d in DISCLAIMERS) or UNOFFICIAL.search(page_text(page)))
    dl_hosts = sorted({describe_host(u) for u in download_links(page, final)})
    foreign_dl = [h for h in dl_hosts if not (h.startswith("github.com") or h == host)]
    if not (ads or brand_claim or foreign_dl):
        return None  # mentions the project, but nothing points to deception
    title = re.search(r"<title[^>]*>(.*?)</title>", page, re.I | re.S)
    return {
        "host": host, "url": final, "status": status, "ips": resolve(host),
        "title": re.sub(r"\s+", " ", html.unescape(title.group(1))).strip()[:150] if title else "",
        "markers": hits, "download_hosts": dl_hosts,
        "links_official": f"github.com/{ORIGINAL}".lower() in low,
        "farm": True, "ads": ads, "brand_claim": brand_claim,
    }


# ------------------------------------------------ misattributing articles --

def main_content(page):
    """The article itself: the longest <article> block, else <main>, else the whole page.
    Keeps site menus, sidebars and related-post lists out of the judgement."""
    blocks = re.findall(r"<article\b[^>]*>(.*?)</article\s*>", page, re.I | re.S)
    if blocks:
        return max(blocks, key=len)
    m = re.search(r"<main\b[^>]*>(.*?)</main\s*>", page, re.I | re.S)
    return m.group(1) if m else page


def slugify(title):
    """The address slug blogs (WordPress and most others) make from a headline."""
    t = unicodedata.normalize("NFKD", fold(title))
    t = "".join(c for c in t if not unicodedata.combining(c))
    return re.sub(r"[^a-z0-9]+", "-", t).strip("-")


def site_family(host):
    """A news site without its language or www subdomain: en.soydemac.com -> soydemac.com."""
    labels = host.split(".")
    return ".".join(labels[1:]) if len(labels) > 2 and labels[0] in EDITION_PREFIXES + ["www"] else host


def edition_hosts(host):
    """Other language editions of a news site: es.example.com -> example.com, www.example.com,
    en.example.com, ... Translated editions usually keep the original's address path."""
    labels = host.split(".")
    base = ".".join(labels[1:]) if len(labels) > 2 and labels[0] in EDITION_PREFIXES + ["www"] else host
    return ({base, f"www.{base}"} | {f"{p}.{base}" for p in EDITION_PREFIXES}) - {host}


def wp_search(host, query):
    """(url, title) of a WordPress site's posts matching a query, via its public REST API."""
    q = urllib.parse.urlencode({"search": query, "per_page": 20, "_fields": "link,title"})
    try:
        posts = fetch_json(f"https://{host}/wp-json/wp/v2/posts?{q}", timeout=20)
    except Exception:
        return []
    if not isinstance(posts, list):
        return []
    return [(p["link"], html.unescape(((p.get("title") or {}).get("rendered")) or ""))
            for p in posts if isinstance(p, dict) and p.get("link")]


def page_text(page):
    """Visible text of an HTML page, folded (scripts, styles and tags removed)."""
    page = re.sub(r"<(script|style|noscript)\b.*?</\1\s*>", " ", page, flags=re.I | re.S)
    return re.sub(r"\s+", " ", fold(html.unescape(TAG.sub(" ", page))))


ISO_DATE = re.compile(r"\b((?:19|20)\d\d)-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])")
DATE_META = re.compile(r"<meta\b[^>]*\b(?:property|name|itemprop)\s*=\s*[\"']?(?:article:published_time|"
                       r"og:article:published_time|datepublished|date|pubdate|publishdate|publish[-_]date|"
                       r"dc\.date(?:\.issued)?|parsely-pub-date|sailthru\.date)[\"'\s>][^>]*>", re.I)
URL_DATE = re.compile(r"/((?:19|20)\d\d)/(0[1-9]|1[0-2])(?:/(0[1-9]|[12]\d|3[01]))?/")


def _iso(text):
    m = ISO_DATE.search(text or "")
    try:
        return datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None
    except ValueError:
        return None


def published_date(page, url="", feed_date=""):
    """When an article was published: the page's metadata (article:published_time, JSON-LD
    datePublished, ...), else a /YYYY/MM/(DD/) address, else the news feed's date, else the
    first <time datetime> in the article. None if unknown."""
    if page:
        for tag in DATE_META.findall(page[:300_000]):
            m = re.search(r"\bcontent\s*=\s*[\"']([^\"']+)", tag, re.I)
            d = _iso(m.group(1)) if m else None
            if d:
                return d
        m = re.search(r"[\"']datePublished[\"']\s*:\s*[\"']([^\"']+)", page)
        if m and _iso(m.group(1)):
            return _iso(m.group(1))
    m = URL_DATE.search(urllib.parse.urlsplit(url).path or "")
    if m:
        return datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3) or 1))
    if feed_date:
        try:
            return email.utils.parsedate_to_datetime(feed_date).date()
        except (TypeError, ValueError):
            d = _iso(feed_date)
            if d:
                return d
    if page:
        m = re.search(r"<time\b[^>]*\bdatetime\s*=\s*[\"']([^\"']+)", main_content(page), re.I)
        if m:
            return _iso(m.group(1))
    return None


def page_lang(page):
    """Primary language a page declares in <html lang>, e.g. "en"; "" if none."""
    m = re.search(r"<html\b[^>]*\blang\s*=\s*[\"']?([A-Za-z]{2,3})", page or "", re.I)
    return m.group(1).lower() if m else ""


def not_a_claim(sentences, i):
    """sentences[i] asks a question ("Can OpenCore Legacy Patcher run macOS 27?") or belongs to a
    correction note (RETRACTED, in it or in the sentence before), so it states nothing."""
    sent = sentences[i].strip()
    return (sent.endswith(("?", "？")) or bool(RETRACTED.search(sent))
            or (i > 0 and bool(RETRACTED.search(sentences[i - 1]))))


def t2_claim(text, context=2):
    """The sentence in which `text` says OpenCore Legacy Patcher (gained) support for T2 Macs, or "":
    one that mentions T2 and a claim word and nothing that negates it or leaves T2 Macs out,
    with the project's name in it or in the `context` sentences around it."""
    sentences = [x for x in SENTENCE_END.split(text) if x.strip()]
    for i, sent in enumerate(sentences):
        if len(sent) > MAX_SENTENCE or not T2_CHIP.search(sent) or EXCLUDED.search(sent):
            continue
        if not_a_claim(sentences, i):
            continue
        if not any(not NEGATED.search(sent[max(0, c.start() - 40):c.start()])
                   for c in SUPPORT_CLAIM.finditer(sent)):
            continue
        if OCLP_NAMES.search(" ".join(sentences[max(0, i - context):i + context + 1])):
            return sent.strip()
    return ""


# Claims about Dortania's OpenCore Legacy Patcher that are false no matter who makes them, checked
# by the upstream tracker (this project's own watch only checks T2): (name, topic, what's wrong)
FALSE_CLAIMS = [
    ("macos27", re.compile(r"macos\s*27(?![0-9])|golden\s*gate"),
     "says OpenCore Legacy Patcher runs macOS 27, which exists only for Apple silicon Macs"),
    ("apple-silicon", re.compile(r"apple[\s-]*silicon|\bm[1-5](?:\s*(?:pro|max|ultra))?[\s-]+(?:chip|mac|macbook|imac)|"
                                 r"\barm64\s+macs?\b|\barm[\s-]*macs?\b|(?:apple|苹果|蘋果)\s*(?:芯片|晶片|シリコン|실리콘)|"
                                 r"(?<![a-z0-9_])m[1-5](?:\s*(?:pro|max|ultra))?[\s-]*(?:芯片|晶片|チップ|칩)"),
     "says OpenCore Legacy Patcher supports Apple silicon Macs; it's made for Intel Macs only"),
]
# Words that let a claim run on: "runs", "lets you install", "boots" (besides SUPPORT_CLAIM)
RUN_CLAIM = languages.pattern(languages.RUN_CLAIM, re.compile(
                       r"\bruns?\b|\binstall(?:s|ing)?\b|\bboots?\b|\bworks?\s+on\b|\bauf\b.{0,20}\binstallier|"
                       r"\bfunciona\b|\bfonctionne\b|\bfunziona\b"))
# Where a sentence turns to something else ("adds Tahoe support, but macOS 27 is Apple-only")
CLAUSE_BREAK = languages.pattern(languages.CLAUSE_BREAK, re.compile(
                          r"[,;:(]|\b(?:but|however|while|whereas|unlike|although|aber|jedoch|pero|aunque|"
                          r"mais|alors que|ma|mentre|mas|enquanto)\b"))


def false_claim(text, names=None):
    """(name, what's wrong, sentence) for the first FALSE_CLAIMS claim in `text`, or None. The
    sentence must name the project, then a claim word, then the topic, in that order and in one
    clause, with nothing that negates or excludes it."""
    sentences = [x for x in SENTENCE_END.split(text) if x.strip()]
    for i, sent in enumerate(sentences):
        if len(sent) > MAX_SENTENCE or EXCLUDED.search(sent) or not_a_claim(sentences, i):
            continue
        for m in OCLP_NAMES.finditer(sent):
            tail = sent[m.end():m.end() + 200]
            for c in list(SUPPORT_CLAIM.finditer(tail)) + list(RUN_CLAIM.finditer(tail)):
                if NEGATED.search(tail[max(0, c.start() - 40):c.start()]) or CLAUSE_BREAK.search(tail[:c.start()]):
                    continue
                rest = tail[c.end():c.end() + 100]
                cut = CLAUSE_BREAK.search(rest)
                rest = rest[:cut.start()] if cut else rest
                for name, topic, what in FALSE_CLAIMS:
                    if (names is None or name in names) and topic.search(rest):
                        return name, what, sent.strip()
    return None


# Feed searches that returned no usable feed, as (feed, query, market, reason); article_candidates
# reports them in one warning instead of one per query and market.
FEED_FAILURES = []
XML_INVALID = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]")
BARE_AMP = re.compile(r"&(?!(?:[A-Za-z][A-Za-z0-9]*|#[0-9]+|#x[0-9A-Fa-f]+);)")
RSS_ITEM = re.compile(r"<item\b[^>]*>(.*?)</item>", re.S | re.I)
CDATA = re.compile(r"<!\[CDATA\[(.*?)\]\]>", re.S)


def _rss_field(block, tag):
    """(text, attributes) of the first <tag> in an RSS item's markup, or ("", {})."""
    m = re.search(rf"<{tag}\b([^>]*?)(?:/>|>(.*?)</{tag}\s*>)", block, re.S | re.I)
    if not m:
        return "", {}
    text = CDATA.sub(lambda c: c.group(1), m.group(2) or "")
    attrs = {k.lower(): html.unescape(v) for k, v in re.findall(r'([\w:-]+)\s*=\s*"([^"]*)"', m.group(1))}
    return html.unescape(re.sub(r"<[^>]+>", "", text)).strip(), attrs


def rss_items(raw):
    """[{title, link, pubDate, source, source_url}] of an RSS feed, or None if `raw` isn't one.

    Bing and Google sometimes answer a feed request with an empty body or an HTML page (a
    consent or bot check, or a market that redirects elsewhere), and Bing's feeds can carry bare
    `&` or control characters that make them not well-formed XML. Those used to fail the whole
    search; a feed that only has such flaws is now repaired or read item by item instead."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    text = text.lstrip("﻿ \t\r\n")
    if not re.search(r"<(?:rss|channel|item)\b", text[:4096], re.I):
        return None
    root = None
    for attempt in (text, BARE_AMP.sub("&amp;", XML_INVALID.sub("", text))):
        try:
            root = ET.fromstring(attempt.encode("utf-8"))
            break
        except ET.ParseError:
            continue
    items = []
    if root is not None:
        for item in root.iter("item"):
            src = item.find("source")
            items.append({
                "title": (item.findtext("title") or "").strip(),
                "link": (item.findtext("link") or "").strip(),
                "pubDate": (item.findtext("pubDate") or "").strip(),
                "source": (src.text or "").strip() if src is not None else "",
                "source_url": src.get("url", "") if src is not None else "",
            })
        return items
    for block in RSS_ITEM.findall(text):
        source, attrs = _rss_field(block, "source")
        items.append({
            "title": _rss_field(block, "title")[0],
            "link": _rss_field(block, "link")[0],
            "pubDate": _rss_field(block, "pubDate")[0],
            "source": source,
            "source_url": attrs.get("url", ""),
        })
    return items


def fetch_feed(name, url, query, market):
    """Items of the RSS feed at `url`, or [] (recorded in FEED_FAILURES) if there is none."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/rss+xml, application/xml;q=0.9, */*;q=0.1"})
        with safe_net.open_url(req, timeout=30, deadline=90) as r:
            raw = safe_net.read_limited(r, MAX_ANSWER)
    except Exception as e:
        FEED_FAILURES.append((name, query, market, str(e) or type(e).__name__))
        return []
    items = rss_items(raw)
    if items is None:
        FEED_FAILURES.append((name, query, market, "empty response" if not raw.strip() else "response is not an RSS feed"))
        return []
    return items


def bing_news(query, market):
    """(url, title, date) from Bing News' RSS feed; links carry the article URL in `url=`."""
    q = urllib.parse.urlencode({"q": query, "format": "rss", "mkt": market, "setlang": market.split("-")[0]})
    out = []
    for item in fetch_feed("Bing News", f"https://www.bing.com/news/search?{q}", query, market):
        link = item["link"]
        real = urllib.parse.parse_qs(urllib.parse.urlsplit(link).query).get("url", [link])[0]
        out.append((real, item["title"], item["pubDate"]))
    return out


def google_news(query, market):
    """(url, title, source host, date) from Google News' RSS feed. Its links are Google
    redirects that need JavaScript, so these items are judged by title and source only."""
    lang, country = (market.split("-") + ["US"])[:2]
    q = urllib.parse.urlencode({"q": query, "hl": market, "gl": country, "ceid": f"{country}:{lang}"})
    out = []
    for item in fetch_feed("Google News", f"https://news.google.com/rss/search?{q}", query, market):
        host = (urllib.parse.urlsplit(item["source_url"]).hostname or "").lower()
        title = item["title"]
        if item["source"] and title.endswith(" - " + item["source"]):
            title = title[: -len(item["source"]) - 3]  # Google appends " - <site name>"
        out.append((item["link"], title, host, item["pubDate"]))
    return out


def report_feed_failures():
    """One warning for all feed searches that returned nothing usable, grouped by feed and reason."""
    if not FEED_FAILURES:
        return
    groups = {}
    for name, query, market, reason in FEED_FAILURES:
        groups.setdefault((name, reason), []).append(f"'{query}' ({market})")
    lines = [f"{name}: {reason} for {len(searches)} search(es): {', '.join(searches)}"
             for (name, reason), searches in sorted(groups.items())]
    print(f"::warning::{len(FEED_FAILURES)} news feed searches returned no feed%0A" + "%0A".join(lines))
    FEED_FAILURES.clear()


def article_candidates(site_host):
    """{host: (url, title, fetchable, feed date)} for news and search hits outside allowlisted sites."""
    found = {}

    def add(url, title, host=None, fetchable=True, date=""):
        host = (host or urllib.parse.urlsplit(url).hostname or "").lower()
        if not host or allowed(host, site_host) or any(host == a or host.endswith("." + a) for a in FARM_ALLOWLIST):
            return
        if host not in found or (fetchable and not found[host][2]):
            found[host] = (url, title, fetchable, date)

    for query in NEWS_QUERIES:
        for market in NEWS_MARKETS:
            for url, title, date in bing_news(query, market):
                add(url, title, date=date)
            for url, title, host, date in google_news(query, market):
                add(url, title, host, fetchable=False, date=date)
            time.sleep(1)
        if BRAVE_KEY:
            for url in brave_search(query):
                add(url, "")
            time.sleep(1.2)
    for host in NEWS_SITES:
        for query in SITE_SEARCHES:
            for url, title in wp_search(host, query):
                add(url, title)
    report_feed_failures()
    print(f"{len(found)} sites with news or search hits to check for misattribution")
    return found


def article_editions(hit, copycats, site_host, malvertising=False, false_claims=False):
    """Other language editions of a flagged article's site: the same address path on each
    edition host, and the edition's own WordPress search. A page only counts as an edition if
    that host serves it itself (no redirect to another host, as sites with catch-all subdomains
    do) and it's in another language than the article (or, without a declared language, has
    another headline), so www.example.com isn't an "edition" of example.com."""
    parts = urllib.parse.urlsplit(hit["url"])
    path = parts.path or "/"
    if (parts.hostname or "").lower() != hit["host"]:  # a Google News link: guess from the headline
        path = f"/{slugify(hit['title'])}/" if hit["title"] else "/"
    out = []
    for host in sorted(edition_hosts(hit["host"])):
        if allowed(host, site_host) or not resolve(host):
            continue
        tries = [(f"https://{host}{path}", "")] if path != "/" else []
        for query in SITE_SEARCHES:
            tries += wp_search(host, query)
        for url, title in tries:
            r = inspect_article(host, url, title, True, copycats, malvertising, false_claims)
            if r and not distinct_edition(hit, host, r):
                r = None
            if r:
                r["edition_of"] = hit["host"]
                out.append(r)
                break
    return out


def distinct_edition(hit, host, r):
    """r is really another edition of hit's article, served by `host` (see article_editions)."""
    if (urllib.parse.urlsplit(r["url"]).hostname or "").lower() != host:
        return False
    if hit.get("lang") and r.get("lang"):
        return hit["lang"] != r["lang"]
    return fold(r.get("title") or "") != fold(hit.get("title") or "")


def inspect_article(host, url, title, fetchable, copycats, malvertising=False, false_claims=False, feed_date=""):
    """An article that presents T2 support as OpenCore Legacy Patcher news without crediting
    this fork. Judged on the page when it can be fetched, otherwise on the headline.
    With malvertising, also any article about the project on a page that loads ad networks
    malicious ads come through (MALVERTISING), whatever it says. With false_claims, also articles
    making one of the FALSE_CLAIMS about Dortania's project (macOS 27, Apple silicon)."""
    status, final, page = fetch(url) if fetchable else (None, url, "")
    if not fetchable and title:
        # Google News only gives a headline: try the address blogs derive from it
        guess = f"https://{host}/{slugify(title)}/"
        g_status, g_final, g_page = fetch(guess)
        if g_page and g_status and g_status < 400 and slugify(title)[:40] in slugify(page_text(g_page)):
            status, final, page = g_status, g_final, g_page
    if page:
        m = re.search(r"<title[^>]*>(.*?)</title>", page, re.I | re.S)
        title = re.sub(r"\s+", " ", html.unescape(m.group(1))).strip() if m else title
    text = page_text(main_content(page)) if page else ""
    head = fold(title)
    claim = t2_claim(head) or t2_claim(text)
    if claim and (any(c in head or c in text for c in CREDITS)
                  or any(p.search(t) for p in (UNOFFICIAL, FORK_WORDS) for t in (head, text))):
        claim = ""  # names the fork or says it's unofficial
    published = published_date(page, final or url, feed_date)
    if claim and published and published < T2_NEWS_SINCE:
        claim = ""  # older than any T2 support to report: Dortania's own news
    low = fold(page)
    mal = sorted({n.rstrip(".") for n in MALVERTISING if n in low})
    wrong = (false_claim(head) or false_claim(text)) if false_claims else None
    if claim:
        kind = "misattribution"
    elif wrong:
        kind, claim = "false-claim", wrong[2]
    elif malvertising and mal and (OCLP_NAMES.search(head) or OCLP_NAMES.search(text)):
        kind = "malvertising"
    else:
        return None
    linked = sorted({f"{o}/{n}" for o, n in re.findall(r"github\.com/([\w.-]+)/([\w.-]+)", low)})
    return {
        "host": host, "url": final, "status": status, "ips": resolve(host), "title": title[:200],
        "markers": [], "download_hosts": sorted({describe_host(u) for u in download_links(page, final)}) if page else [],
        "links_official": f"github.com/{ORIGINAL}".lower() in low,
        "article": True, "claim": claim[:400], "judged_on": "page" if page else "headline",
        "dortania": "dortania" in low or "dortania" in head,
        "copycat_links": [r for r in linked if r.lower() in copycats],
        "ads": sorted({a for a in AD_NETWORKS if a in low}),
        "malvertising": mal, "kind": kind, "false_claim": wrong[1] if wrong and kind == "false-claim" else "",
        "lang": page_lang(page), "published": published.isoformat() if published else "",
        "key": f"article:{host}",
    }


def find_articles(site_host, copycats, extra=(), malvertising=False, false_claims=False):
    """Misattributing articles, one result per site with all its language editions in
    r["editions"] (keyed article:<site>). `extra` adds (url, title) pairs to re-check,
    e.g. articles found on earlier runs that today's feeds don't list."""
    arts = article_candidates(site_host)
    for url, title in extra:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        if host and host not in arts:
            arts[host] = (url, title, True, "")
    with cf.ThreadPoolExecutor(max_workers=16) as ex:
        hits = [r for r in ex.map(lambda kv: inspect_article(kv[0], *kv[1][:3], copycats, malvertising,
                                                             false_claims, feed_date=kv[1][3]), arts.items()) if r]
    # Translated editions (en.soydemac.com for soydemac.com) rarely show up in news feeds
    known = {r["host"] for r in hits}
    for hit in list(hits):
        for r in article_editions(hit, copycats, site_host, malvertising, false_claims):
            if r["host"] not in known:
                known.add(r["host"])
                hits.append(r)
    families = {}
    for r in sorted(hits, key=lambda r: (bool(r.get("edition_of")), r["host"])):
        families.setdefault(site_family(r["host"]), []).append(r)
    out = []
    for family, group in families.items():
        main_hit = group[0]
        main_hit["key"] = f"article:{family}"
        main_hit["family"] = family
        main_hit["editions"] = [(r["host"], r["url"], r["title"]) for r in group[1:]]
        main_hit.pop("edition_of", None)
        out.append(main_hit)
    return out



# ----------------------------------------------------------------- texts --




def tracker_entry(r, tracker):
    """(section, key, info) of a result for the tracker issue."""
    shown = unpuny(r["host"])
    if r.get("article"):
        family = r.get("family", r["host"])
        if r.get("kind") == "false-claim":
            what = f"{r['false_claim']}: “{unlinked(r['title'] or r['claim'][:140])}”"
        elif r.get("kind") == "malvertising":
            what = f"article about the project on a page with risky ads: “{unlinked(r['title'])}”"
        else:
            what = (f"presents BridgePatcher's T2 support as news about Dortania's OpenCore Legacy Patcher, "
                    f"without naming BridgePatcher: “{unlinked(r['title'])}”")
        hosts = [h for h, _u, _t in r.get("editions", [])]
        what += f" ({r['url']})"
        if hosts:
            what += f". Also in {len(hosts)} other language edition(s): {', '.join(hosts)}"
        if r.get("copycat_links"):
            what += f". Links to copycat repos: {', '.join(r['copycat_links'])}"
        if r.get("malvertising"):
            what += f". Risky ad networks: {', '.join(r['malvertising'])}"
        return "articles", family, {"name": family, "source": "misattributed-article", "what": what}
    key = norm_watch_key(r)
    label = r.get("label", r["host"])
    marks = [m for m in r.get("markers", []) if m not in (FORMER_HOST_MARK, KNOWN_SITE_MARK, COPYCAT_MARK)]
    if r.get("threats"):
        status = f"🟢 online, ⛔ {', '.join(attack_names(r['threats']))} (HTTP {r['status']})"
    elif r.get("for_sale"):
        status = "🟡 parked or for sale"
    elif r.get("unused"):
        status = "🟡 registered, no website"
    elif r.get("down"):
        status = f"⚪ set up, offline for now ({'HTTP ' + str(r['status']) if r['status'] else 'no response'})"
    elif r.get("fake404"):
        status = f"🟠 fake 404 (HTTP {r['status']})"
    elif r.get("farm"):
        status = "🟢 content farm"
    elif r.get("unchecked"):
        status = f"🟢 online, {UNCHECKED}"
    elif r.get("redirect"):
        status = f"🟢 online, {REDIRECTS} {r['redirect']['to']}"
    else:
        status = f"🟢 online (HTTP {r['status']})" if r.get("status") else "🟢 registered"
    status += site_notes(r)
    parts = list(r.get("threats") or []) + ([redirect_note(r)] if r.get("redirect") else [])
    if r.get("markers") and r["markers"][0] == FORMER_HOST_MARK:
        parts.append("former official address of this project, no longer ours")
    if r.get("markers") and r["markers"][0] == KNOWN_SITE_MARK:
        parts.append("known impersonation site")
    if r.get("repo"):
        parts.append(f"site of the copycat repo {r['repo']}")
    if r.get("title"):
        parts.append(f"“{unlinked(r['title'])}”")
    if marks:
        parts.append("names the project")
    if r.get("unused"):
        parts.append("somebody else registered the project's name as a domain")
    if r.get("new_registration"):
        parts.append(f"domain registered in the last {NRD_DAYS} days")
    if r.get("download_hosts"):
        parts.append(f"downloads point to {', '.join(r['download_hosts'])}")
    if r.get("ads"):
        parts.append(f"ads: {', '.join(r['ads'])}")
    if shown != r["host"]:
        parts.append(f"shown in browsers as {shown}")
    prior = tracker.entry("sites", key) or {}
    report = prior.get("report")
    if not report:
        if r["host"].endswith(".github.io"):
            report = "GitHub: Report repository / Block or report on the account"
        elif platform_of(r["host"]):
            report = f"{platform_of(r['host'])} (its report form)"
        else:
            reg = rdap(r["host"]) if not DRY_RUN else {}
            report = (f"{reg.get('registrar') or 'registrar'} ({reg.get('abuse') or 'abuse contact unknown'}), "
                      "hosting provider, Google Safe Browsing")
    # The GitHub account behind the site, when it's known, is mentioned next to it (bridgepatcher_tracker.people())
    owner = github_owner(r["host"], r.get("repo")) if not DRY_RUN else ""
    kind = squat_type(r["host"]) or ("Impersonation" if r.get("repo") or KNOWN_SITE_MARK in r.get("markers", []) else "")
    return "sites", key, {"name": label, "source": "typosquat-site", "status": status, "type": kind,
                          "what": "; ".join(parts) or "lookalike name", "report": report,
                          "people": [owner] if owner else []}


# What makes a repository malicious through its website: tracker field -> (the reason for a site
# result r, or None, and the status of an entry listed only for it once that's gone)
SITE_REASONS = {
    "fake_404": (lambda r: (f"its site {r.get('label', r['host'])} serves its own 'not found' page "
                            f"(HTTP {r['status']}), so it can switch to real content at any moment")
                 if r.get("fake404") else None,
                 "✅ its site no longer serves a fake 404"),
    "site_threat": (lambda r: f"its site {r.get('label', r['host'])} attacks visitors: {'; '.join(r['threats'])}"
                    if r.get("threats") else None,
                    "✅ its site no longer attacks visitors"),
}


def mark_fake_404_repos(tracker, results, checked):
    """A repository whose website serves a fake 404 (its own "not found" page: the site is set up
    and can switch to real content at any moment), or attacks its visitors (ClickFix, phishing or malware,
    see site_threats()), is malicious: its tracker entry gets the reason in fake_404 or site_threat (see
    bridgepatcher_tracker.MALICIOUS), and is added if no watch lists it yet. checked: the repositories
    whose sites this run looked at; their reason is cleared once it's gone."""
    for field, (reason_of, gone) in SITE_REASONS.items():
        found = {}
        for r in results:
            reason = r.get("repo") and reason_of(r)
            if reason:
                found.setdefault(r["repo"].lower(), (r["repo"], reason))
        for key, (name, reason) in sorted(found.items()):
            if tracker.dismissed(key):
                continue
            if tracker.entry("repos", key):
                tracker.upsert("repos", key, {field: reason})
            else:
                tracker.upsert("repos", key, {"name": name, "source": "typosquat-site", "status": "⚠️ suspicious",
                                              "what": reason, field: reason})
        for key in sorted(tracker.keys("repos") & checked - set(found)):
            e = tracker.entry("repos", key)
            if e.get(field):
                info = {field: ""}
                others = [f for f in SITE_REASONS if f != field and e.get(f)]
                if e.get("source") == "typosquat-site" and not others:  # listed only for its website
                    info["status"] = gone
                tracker.upsert("repos", key, info)


def clear_unpublished(tracker, found):
    """Listed websites this run didn't find (found: the tracker keys it did) that turn out to have nothing
    published, only the host's own error page (see stock_error_page()), or whose unused domain (🟡) isn't
    registered any more: they drop off the list a few days later. Anything else stays as it is."""
    for key in sorted(tracker.keys("sites") - found):
        e = tracker.entry("sites", key)
        status = str(e.get("status") or "")
        if e.get("source") != "typosquat-site" or status.startswith(("🔴", "✅")):
            continue
        host, path = split_address(e.get("name") or key)
        if status.startswith("🟡") and nameservers(registrable(host)) == []:
            tracker.upsert("sites", key, {"status": "✅ no longer registered"})
            continue
        code, _final, page = fetch(f"https://{host}{path}", error_body=True)
        if code and code >= 400 and stock_error_page(page):
            tracker.upsert("sites", key, {"status": "✅ nothing is published there (the host's own error page)"})


def norm_watch_key(r):
    return re.sub(r"#(live|down)$", "", (r.get("key") or r["host"]).lower()).rstrip("/")


# ------------------------------------------------------------------ main --

def main():
    repo = get(f"/repos/{ORIGINAL}")
    owner, name = repo["owner"]["login"], repo["name"]
    site_url, site_host, site_path = site_info(owner, name)
    keywords = KEYWORDS or [name.lower(), name.lower().replace("-", "")]

    summary(f"## Lookalike site scan for `{site_url}`" + (" (dry run)" if DRY_RUN else ""))

    targets, new_regs = {}, set()
    if QUICK_RUN:
        print("QUICK_RUN: checking only FORMER_HOSTS, KNOWN_SITES and copycat repositories' websites")
    else:
        targets = {h: "/" for h in domain_candidates(keywords) | names_under_all_endings(keywords)}
        for kw in CT_KEYWORDS:
            for h in ct_hosts(kw):
                targets.setdefault(h, "/")
        targets.update(github_pages_candidates(site_host, site_path))
        for h in former_name_pages():
            targets.setdefault(h, "/")
        new_regs = {d for d in nrd_domains(NRD_DAYS) if nrd_match(d)} if NRD_KEYWORDS else set()
        for h in new_regs:
            targets.setdefault(h, "/")
        targets = {h: p for h, p in targets.items() if not allowed(h, site_host)}
    print(f"{len(targets)} hostnames to check")

    with cf.ThreadPoolExecutor(max_workers=48) as ex:
        results = [r for r in ex.map(lambda hp: inspect(*hp), targets.items()) if r]
    results = cybersquats(targets, results, repo["created_at"][:10])

    # Content farms under unrelated domain names, found through web search
    farm_urls = {} if QUICK_RUN else {h: u for h, u in farm_candidates(site_host).items()
                                       if h not in {r["host"] for r in results}}
    with cf.ThreadPoolExecutor(max_workers=16) as ex:
        results += [r for r in ex.map(lambda hu: inspect_farm(*hu), farm_urls.items()) if r]

    # A lookalike domain registered in the last few days counts even before it shows
    # any content, so it's caught before it goes live.
    found_hosts = {r["host"] for r in results}
    for r in results:
        r["new_registration"] = r["host"] in new_regs
    for host in sorted(new_regs - found_hosts):
        if allowed(host, site_host):
            continue
        results.append({
            "host": host, "url": f"http://{host}/", "status": None, "ips": resolve(host),
            "title": "", "markers": [], "download_hosts": [], "links_official": False,
            "new_registration": True,
        })

    # Former official addresses and known impersonation sites are checked every run and
    # reported once something is published there (again). Their issues use their own key
    # (<address>#live), so a closed issue from an earlier finding doesn't hide them.
    watched = [(h, FORMER_HOST_MARK) for h in FORMER_HOSTS] + [(u, KNOWN_SITE_MARK) for u in KNOWN_SITES]
    by_host = {r["host"]: r for r in results if not r.get("farm")}
    for address, mark in watched:
        host, path = split_address(address)
        if not host:
            print(f"::warning::Can't read watched address '{address}'; skipped")
            continue
        if path == "/" and host in by_host:  # already found by the lookalike scan
            r = by_host[host]
            r["markers"].insert(0, mark)
            r["key"] = watch_key(host, path)
            continue
        r = inspect_watched(host, path, mark, report_down=mark == KNOWN_SITE_MARK)
        if r:
            results.append(r)

    # Websites of copycat repositories (their homepage link or GitHub Pages site)
    watched_keys = {watch_key(*split_address(a)) for a, _ in watched}
    # In a fork, the official repository (and the fork's parent) is ours too, not a copycat
    upstream = {(repo.get(k) or {}).get("owner", {}).get("login", "") for k in ("parent", "source")}
    repos = copycat_repos(ORIGINAL, upstream)

    # Articles presenting this fork's T2 support as OpenCore Legacy Patcher news (daily runs only)
    if not QUICK_RUN and NEWS_QUERIES:
        results += find_articles(site_host, set(repos))
    all_sites = copycat_sites(repos, site_host)
    for r in results:  # a KNOWN_SITES entry that is also a copycat repo's site: name the repo
        if r.get("key") and not r.get("repo"):
            for hp, (repo, _own) in all_sites.items():
                if watch_key(*hp).split("#")[0] == r["key"].split("#")[0]:
                    r["repo"] = repo
    sites = {hp: v for hp, v in all_sites.items() if watch_key(*hp) not in watched_keys}
    print(f"{len(repos)} copycat repositories, {len(sites)} websites of theirs to check")
    by_key = {r.get("key", r["host"]): r for r in results}
    harmless = {}  # tracker keys of forks' and related projects' websites that deceive nobody: status to show
    for (host, path), (repo, own_pages) in sites.items():
        key = watch_key(host, path)
        if key in by_key or (path == "/" and host in by_key):  # already found by the lookalike scan
            hit = by_key.get(key) or by_key[host]
            hit["markers"].insert(0, COPYCAT_MARK)
            hit.update(key=key, repo=repo)
            continue
        fork = judged_as_fork(repos.get(repo.lower()) or {})
        related = only_mentions(repos.get(repo.lower()) or {})
        r = inspect_watched(host, path, COPYCAT_MARK, repo=repo, need_marker=not own_pages,
                            report_down=own_pages and host.endswith(".github.io") and not (fork or related))
        if r and fork and not deceives(r, repo, host):
            print(f"  {host}{path} ({repo}): a fork's site that deceives nobody; not reported")
            harmless[re.sub(r"#(live|down)$", "", key).rstrip("/")] = HARMLESS_FORK
            continue
        if r and related and not deceives(r, repo, host) and not claims_project(r):
            print(f"  {host}{path} ({repo}): site of a project of its own that only mentions this one; not reported")
            harmless[re.sub(r"#(live|down)$", "", key).rstrip("/")] = HARMLESS_RELATED
            continue
        if r:
            # a fork's site, or a related project's deceiving one, goes in the lookalike issue
            # (see bridgepatcher_tracker.is_lookalike())
            r["fork"] = fork or related
            results.append(r)
            by_key[key] = r

    # Findings go into the tracker issue (bridgepatcher_tracker.py), one entry per site or article
    tracker = Tracker("lookalike-site watch", DRY_RUN)
    if tracker.paused:
        summary("The tracker issue is closed, so the watch is paused. Reopen it to resume.")
        return
    new = 0
    for r in sorted(results, key=lambda r: r["host"]):
        section, key, info = tracker_entry(r, tracker)
        if r.get("fork") and section == "sites":
            info["fork"] = True
        watched = bool(set(r.get("markers") or []) & {FORMER_HOST_MARK, KNOWN_SITE_MARK, COPYCAT_MARK})
        if tracker.dismissed(key) and not (watched and info.get("status", "")[:1] in ("🟢", "🟠")):
            continue
        existing = tracker.entry(section, key)
        if existing and existing.get("source") not in (None, "typosquat-site", "misattributed-article", "sites"):
            continue  # listed by another watch
        if not existing:
            new += 1
            summary(f"- **{info['name']}** ({section[:-1]}) — {info.get('status', '')} {info['what'][:200]}")
        if not DRY_RUN:
            watched = bool(set(r.get("markers") or []) & {FORMER_HOST_MARK, KNOWN_SITE_MARK, COPYCAT_MARK})
            tracker.upsert(section, key, info, revive_when_online=watched)
    if not DRY_RUN:
        mark_fake_404_repos(tracker, results, {repo.lower() for repo, _own in all_sites.values()})
        # Forks' websites listed before that deceive nobody drop off the list a few days after this
        for key, status in sorted(harmless.items()):
            if (tracker.entry("sites", key) or {}).get("source") == "typosquat-site":
                tracker.upsert("sites", key, {"status": status})
        clear_unpublished(tracker, {norm_watch_key(r) for r in results if not r.get("article")} | set(harmless))
    tracker.save()
    summary(f"\n{new} new lookalike sites or articles found ({len(results)} matching in total).")


if __name__ == "__main__":
    try:
        main()
    except SiteBlocked as e:
        summary(f"\nStopped: {e} may be blocking this runner. The scan runs again through a VPN or, failing "
                "that, on the Linux fallback job.")
        raise SystemExit(3) from None
