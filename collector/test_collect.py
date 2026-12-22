"""Offline tests: no network. Synthetic Atom and RSS documents."""
import hashlib, sys, unittest, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import collect as C


def atom(entries, nxt=None):
    links = f'<link rel="next" href="{nxt}"/>' if nxt else ""
    es = "".join(f"<entry><id>{i}</id><title>t{i}</title><published>{p}</published><updated>{u}</updated></entry>" for i, p, u in entries)
    return f'<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom">{links}{es}</feed>'.encode()


def rss(items):
    its = "".join(f"<item><guid>{g}</guid><title>x</title><pubDate>{d}</pubDate></item>" for g, d in items)
    return f'<?xml version="1.0"?><rss version="2.0"><channel>{its}</channel></rss>'.encode()


def page(body, at="2026-12-20T10:00:00.000Z"):
    p = C.parse_feed(body)
    return {"retrieved_at": at, "sha256": hashlib.sha256(body).hexdigest(), "rows": p["rows"], "next": p["next"]}


def fort(items):
    its = "".join(f"<item><title>t</title><link>https://fortiguard.fortinet.com/psirt/{g}</link><guid>https://fortiguard.fortinet.com/psirt/{g}</guid>"
                  f"<description>&lt;p&gt;&lt;em&gt;{rev}&lt;/em&gt;&lt;/p&gt;</description><pubDate>{pub}</pubDate></item>"
                  for g, pub, rev in items)
    return f'<?xml version="1.0"?><rss version="2.0"><channel>{its}</channel></rss>'.encode()


class T(unittest.TestCase):
    def test_urls_stay_in_official_feed_scope(self):
        self.assertTrue(C.allowed_feed_url("https://fortiguard.fortinet.com/rss/ir.xml"))
        self.assertTrue(C.allowed_feed_url("https://filestore.fortinet.com/fortiguard/rss/ir.xml"))
        self.assertTrue(C.allowed_feed_url("https://feeds.feedburner.com/GoogleChromeReleases"))
        self.assertTrue(C.allowed_feed_url("https://www.blogger.com/feeds/8982037438137564684/posts/default?start-index=26&max-results=25"))
        for bad in ["https://www.fortiguard.com/rss/ir.xml",                 # old host, redirect target unknown
                    "https://fortiguard.fortinet.com/other",                 # other path
                    "http://fortiguard.fortinet.com/rss/ir.xml",             # downgrade
                    "https://user:pw@filestore.fortinet.com/fortiguard/rss/ir.xml",
                    "https://filestore.fortinet.com:8443/fortiguard/rss/ir.xml",
                    "https://www.blogger.com/feeds/1111/posts/default",      # another blog
                    "https://evil.example/fortiguard/rss/ir.xml"]:
            self.assertFalse(C.allowed_feed_url(bad), bad)
        self.assertFalse(C.allowed_feed_url("https://filestore.fortinet.com/fortiguard/rss/ir.xml", C.CHROME_HOSTS))

    def setUp(self):
        import os
        self._env = {k: os.environ.get(k) for k in ("GITHUB_EVENT_NAME", "DISPATCH_TRIGGER")}

    def tearDown(self):
        import os
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_dispatch_trigger_label_is_sanitized(self):
        import os
        os.environ["GITHUB_EVENT_NAME"] = "workflow_dispatch"   # independent of the event running the tests
        for raw, want in [("hourly-dispatcher", "hourly-dispatcher"), ("Hourly-Dispatcher", "hourly-dispatcher"),
                          ("", None), ("a b", None), ("$(id)", None), ("x" * 60, "x" * 40), ("hourlyé", None)]:
            os.environ["DISPATCH_TRIGGER"] = raw
            self.assertEqual(C.dispatch_trigger(), want, raw)
        os.environ.pop("DISPATCH_TRIGGER", None)
        self.assertIsNone(C.dispatch_trigger())

    def test_push_runs_take_the_label_from_the_tick_file(self):
        import os, tempfile, pathlib as pl
        old_root = C.ROOT
        try:
            C.ROOT = pl.Path(tempfile.mkdtemp())
            (C.ROOT / "ticks").mkdir()
            (C.ROOT / "ticks" / "tick.json").write_text('{"trigger": "hourly-dispatcher", "requested_at": "2026-12-20T18:40:00Z"}')
            os.environ["GITHUB_EVENT_NAME"] = "push"; os.environ["DISPATCH_TRIGGER"] = "ignored"
            self.assertEqual(C.dispatch_trigger(), "hourly-dispatcher")
            os.environ["GITHUB_EVENT_NAME"] = "schedule"; os.environ.pop("DISPATCH_TRIGGER")
            self.assertIsNone(C.dispatch_trigger())                 # tick file ignored when not a push run
            os.environ["GITHUB_EVENT_NAME"] = "push"
            (C.ROOT / "ticks" / "tick.json").write_text('{"trigger": "$(id)"}')
            self.assertIsNone(C.dispatch_trigger())
            (C.ROOT / "ticks" / "tick.json").write_text('not json')
            self.assertIsNone(C.dispatch_trigger())
        finally:
            C.ROOT = old_root

    def test_redirect_guard_records_and_refuses(self):
        h = C.FeedRedirect()
        req = C.urllib.request.Request("https://fortiguard.fortinet.com/rss/ir.xml"); req.hops = []
        ok = h.redirect_request(req, None, 302, "Found", {}, "https://filestore.fortinet.com/fortiguard/rss/ir.xml")
        self.assertEqual(ok.full_url, "https://filestore.fortinet.com/fortiguard/rss/ir.xml")
        self.assertEqual(req.hops, [{"status": 302, "target": "https://filestore.fortinet.com/fortiguard/rss/ir.xml"}])
        for target in ["https://evil.example/x?token=secret", "http://filestore.fortinet.com/fortiguard/rss/ir.xml",
                       "https://www.blogger.com/feeds/8982037438137564684/posts/default"]:
            req2 = C.urllib.request.Request("https://fortiguard.fortinet.com/rss/ir.xml"); req2.hops = []
            with self.assertRaises(C.ScopeRedirect) as cm:
                h.redirect_request(req2, None, 301, "Moved", {}, target)
            self.assertEqual(cm.exception.code, 301)
            self.assertNotIn("secret", cm.exception.target)          # query never recorded

    def test_empty_continuation_and_missing_id_are_blockers(self):
        b = atom([("a", "2026-12-20T09:00:00Z", "2026-12-20T09:00:00Z")], nxt="p2")
        for tail in [atom([]), atom([("", "2026-12-19T09:00:00Z", "2026-12-19T09:00:00Z")])]:
            self.assertEqual(C.axis_chain([page(b), page(tail)], "published")["blocker"],
                             "empty_page_or_missing_row_id")

    def test_rss_parsing_and_utc(self):
        p = C.parse_feed(rss([("g1", "Sat, 20 Dec 2026 09:00:00 +0300"), ("g2", "Fri, 19 Dec 2026 10:00:00 GMT")]))
        self.assertEqual(p["rows"][0]["published"], "2026-12-20T06:00:00Z")
        self.assertEqual(p["kind"], "rss")

    def test_time_without_zone_is_unknown(self):
        self.assertIsNone(C.parse_time("2026-12-20T09:00:00"))

    def test_doctype_refused(self):
        with self.assertRaises(ValueError):
            C.parse_feed(b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><rss/>')

    def test_chain_with_shared_id_reaches_older_rows(self):
        p1 = page(atom([("a", "2026-12-20T09:00:00Z", "2026-12-20T09:00:00Z"), ("b", "2026-12-19T09:00:00Z", "2026-12-19T09:00:00Z")], nxt="p2"))
        p2 = page(atom([("b", "2026-12-19T09:00:00Z", "2026-12-19T09:00:00Z"), ("c", "2026-12-17T09:00:00Z", "2026-12-17T09:00:00Z")]))
        r = C.axis_chain([p1, p2], "published")
        self.assertEqual((r["blocker"], r["oldest_proven"], r["rows_in_chain"]), (None, "2026-12-17T09:00:00Z", 3))

    def test_equal_timestamp_boundary_is_gap(self):
        p1 = page(atom([("a", "2026-12-20T09:00:00Z", "2026-12-20T09:00:00Z"), ("b", "2026-12-19T09:00:00Z", "2026-12-19T09:00:00Z")], nxt="p2"))
        p2 = page(atom([("c", "2026-12-19T09:00:00Z", "2026-12-19T09:00:00Z")]))
        r = C.axis_chain([p1, p2], "published")
        self.assertEqual((r["blocker"], r["oldest_proven"]), ("equal_timestamp_boundary", "2026-12-19T09:00:00Z"))

    def test_repeated_page_stops_chain(self):
        b = atom([("a", "2026-12-20T09:00:00Z", "2026-12-20T09:00:00Z")], nxt="p2")
        r = C.axis_chain([page(b), page(b)], "published")
        self.assertEqual(r["blocker"], "repeated_page")
        self.assertEqual(r["pages_in_chain"], 1)

    def test_unordered_axis_does_not_count(self):
        p = page(atom([("a", "2026-12-20T09:00:00Z", "2026-12-18T09:00:00Z"), ("b", "2026-12-19T09:00:00Z", "2026-12-20T08:00:00Z")]))
        self.assertEqual(C.axis_chain([p], "updated")["blocker"], "not_ordered_by_updated")
        self.assertIsNone(C.axis_chain([p], "published")["blocker"])

    def test_rss_has_no_updated_axis(self):
        p = page(rss([("g1", "Sat, 20 Dec 2026 09:00:00 GMT")]))
        self.assertEqual(C.axis_chain([p], "updated")["blocker"], "rows_without_updated_time")

    def test_error_head_is_blocker(self):
        r = C.axis_chain([{"retrieved_at": "x", "error": "HTTP 403", "rows": []}], "published")
        self.assertEqual(r["blocker"], "HTTP 403")

    def test_collect_source_follows_next_until_lookback(self):
        docs = {
            "u1": atom([("a", "2026-12-20T09:00:00Z", "2026-12-20T09:00:00Z"), ("b", "2026-12-19T12:00:00Z", "2026-12-19T12:00:00Z")], nxt="u2"),
            "u2": atom([("b", "2026-12-19T12:00:00Z", "2026-12-19T12:00:00Z"), ("c", "2026-12-17T12:00:00Z", "2026-12-17T12:00:00Z")], nxt="u3"),
            "u3": atom([("d", "2026-12-10T12:00:00Z", "2026-12-10T12:00:00Z")]),
        }
        calls = []

        def fake(url):
            calls.append(url)
            b = docs[url]
            return {"request_url": url, "status": 200, "final_url": url, "retrieved_at": "2026-12-20T10:00:00.000Z",
                    "bytes": len(b), "sha256": hashlib.sha256(b).hexdigest(), "_body": b}
        orig, orig_sleep = C.fetch, C.time.sleep
        C.fetch, C.time.sleep = fake, (lambda s: None)
        try:
            rec, raws = C.collect_source({"id": "x", "check": "c", "route": "r", "scope_note": "s", "url": "u1",
                                          "axes": ["published"], "max_pages": 6}, 48)
        finally:
            C.fetch, C.time.sleep = orig, orig_sleep
        self.assertEqual(calls, ["u1", "u2"])                 # stopped once a row older than 48 h was seen
        self.assertEqual(rec["stopped_reason"], "lookback_reached")
        self.assertEqual(rec["axes"]["published"]["oldest_proven"], "2026-12-17T12:00:00Z")
        self.assertEqual(len(raws), 2)
        self.assertTrue(all(hashlib.sha256(b).hexdigest() == s for s, b in raws))


if __name__ == "__main__":
    unittest.main(verbosity=1)

class Fortinet(unittest.TestCase):
    def axes(self, items):
        p = page(fort(items))
        return C.revised_axes([p], ["revised", "published"])

    def test_ordered_by_revised_proves_both_axes(self):
        a = self.axes([("FG-IR-26-280", "Wed, 09 Dec 2026 00:00:00 -0700", "Revised on 2026-12-18 00:00:00"),
                       ("FG-IR-26-297", "Mon, 14 Dec 2026 00:00:00 -0700", "Revised on 2026-12-14 00:00:00"),
                       ("FG-IR-26-163", "Wed, 12 Aug 2026 00:00:00 -0700", "Revised on 2026-12-09 00:00:00")])
        for ax in ("revised", "published"):
            self.assertIsNone(a[ax]["blocker"])
            self.assertEqual(a[ax]["oldest_proven"], "2026-12-10T12:00:00Z")   # 9 Dec + 36 h
            self.assertEqual(a[ax]["precision"], "date")

    def test_row_bounds_and_link(self):
        p = C.parse_feed(fort([("FG-IR-26-280", "Wed, 09 Dec 2026 00:00:00 -0700", "Revised on 2026-12-18 00:00:00")]))
        r = p["rows"][0]
        self.assertEqual((r["revised_date"], r["published_local_date"]), ("2026-12-18", "2026-12-09"))
        self.assertEqual((r["revised_latest_utc"], r["published_latest_utc"]), ("2026-12-19T12:00:00Z", "2026-12-10T12:00:00Z"))
        self.assertEqual(r["link"], "https://fortiguard.fortinet.com/psirt/FG-IR-26-280")

    def test_blockers(self):
        cases = {
            "not_ordered_by_revised": [("a", "Wed, 09 Dec 2026 00:00:00 -0700", "Revised on 2026-12-09"),
                                       ("b", "Wed, 09 Dec 2026 00:00:00 -0700", "Revised on 2026-12-10")],
            "revised_before_published": [("a", "Wed, 09 Dec 2026 00:00:00 -0700", "Revised on 2026-12-08")],
            "rows_without_single_revised_date": [("a", "Wed, 09 Dec 2026 00:00:00 -0700", "no stamp")],
            "duplicate_row_id": [("a", "Wed, 09 Dec 2026 00:00:00 -0700", "Revised on 2026-12-10"),
                                 ("a", "Wed, 09 Dec 2026 00:00:00 -0700", "Revised on 2026-12-09")],
        }
        for want, items in cases.items():
            a = self.axes(items)
            self.assertEqual(a["revised"]["blocker"], want)
            self.assertIsNone(a["published"]["oldest_proven"])
        two = "Revised on 2026-12-10 Revised on 2026-12-11"
        self.assertEqual(self.axes([("a", "Wed, 09 Dec 2026 00:00:00 -0700", two)])["revised"]["blocker"],
                         "rows_without_single_revised_date")

    def test_error_head(self):
        a = C.revised_axes([{"retrieved_at": "x", "error": "HTTP 503", "rows": []}], ["revised"])
        self.assertEqual(a["revised"]["blocker"], "HTTP 503")

    def test_atom_link(self):
        b = b'<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><entry><id>i</id><title>t</title><link rel="alternate" href="https://chromereleases.googleblog.com/2026/12/x.html"/><published>2026-12-18T20:33:17Z</published><updated>2026-12-18T20:38:37Z</updated></entry></feed>'
        self.assertEqual(C.parse_feed(b)["rows"][0]["link"], "https://chromereleases.googleblog.com/2026/12/x.html")


class Split(unittest.TestCase):
    def pg(self, rows):
        return [{"retrieved_at": "2026-12-21T06:00:00.000Z", "rows": rows}]

    def r(self, i, pub, link=None):
        return {"id": i, "published": pub, "updated": pub, "link": link}

    def test_sorted_feed_covers_all(self):
        a = C.split_axes(self.pg([self.r("a", "2026-12-21T05:00:00Z"), self.r("b", "2026-12-20T05:00:00Z")]), ["published"])
        self.assertEqual((a["published"]["oldest_proven"], a["published"]["blocker"], a["published"]["rows_in_chain"]),
                         ("2026-12-20T05:00:00Z", None, 2))

    def test_local_inversion_cuts_at_last_clean_split(self):
        rows = [self.r("a", "2026-12-21T05:00:00Z"), self.r("b", "2026-12-20T05:00:00Z"),
                self.r("c", "2026-10-21T00:35:26Z"), self.r("d", "2026-10-21T15:41:41Z"), self.r("e", "2026-06-01T00:00:00Z")]
        a = C.split_axes(self.pg(rows), ["published"])["published"]
        self.assertEqual((a["oldest_proven"], a["rows_in_chain"], a.get("rows_after_split")), ("2026-06-01T00:00:00Z", 5, None))
        rows2 = rows[:4]                                   # inversion at the very end: cannot include c or d
        a2 = C.split_axes(self.pg(rows2), ["published"])["published"]
        self.assertEqual((a2["oldest_proven"], a2["rows_in_chain"]), ("2026-12-20T05:00:00Z", 2))

    def test_head_inversion_still_bounded(self):
        rows = [self.r("a", "2026-12-20T05:00:00Z"), self.r("b", "2026-12-21T05:00:00Z"), self.r("c", "2026-12-19T05:00:00Z")]
        a = C.split_axes(self.pg(rows), ["published"])["published"]
        self.assertEqual((a["oldest_proven"], a["rows_in_chain"]), ("2026-12-19T05:00:00Z", 3))

    def test_sequence_mode_ascending_feed(self):
        rows = [self.r(f"https://news-web.php.net/php.announce/{n}", f"2026-12-{n-500:02d}T00:00:00Z",
                       f"https://news-web.php.net/php.announce/{n}") for n in (502, 503, 504)]
        a = C.split_axes(self.pg(rows), ["published"], r"/php\.announce/(\d+)$")["published"]
        self.assertEqual((a["oldest_proven"], a["blocker"]), ("2026-12-02T00:00:00Z", None))
        gap = [rows[0], rows[2]]
        self.assertEqual(C.split_axes(self.pg(gap), ["published"], r"/php\.announce/(\d+)$")["published"]["blocker"], "sequence_gap")

    def test_no_clean_split(self):
        rows = [self.r("a", "2026-12-20T05:00:00Z"), self.r("b", "2026-12-21T05:00:00Z")]
        self.assertEqual(C.split_axes(self.pg(rows), ["published"])["published"]["blocker"], "no_clean_split_on_published")

    def test_missing_time_and_duplicates(self):
        self.assertEqual(C.split_axes(self.pg([self.r("a", None)]), ["published"])["published"]["blocker"], "rows_without_published_time")
        self.assertEqual(C.split_axes(self.pg([self.r("a", "x"), self.r("a", "y")]), ["published"])["published"]["blocker"],
                         "missing_or_duplicate_row_id")

    def test_new_hosts_are_exact(self):
        for ok in ["https://news-web.php.net/group.php?group=php.announce&format=rss", "https://www.php.net/feed.atom",
                   "https://feeds.feedburner.com/TheHackersNews", "https://www.cisa.gov/cybersecurity-advisories/all.xml"]:
            self.assertTrue(C.allowed_feed_url(ok), ok)
        for bad in ["https://www.php.net/other", "https://www.cisa.gov/", "http://www.php.net/feed.atom"]:
            self.assertFalse(C.allowed_feed_url(bad), bad)
        self.assertEqual(C.source_hosts("https://www.php.net/feed.atom"), {"www.php.net"})

    def test_one_failing_source_does_not_stop_the_run(self):
        import tempfile, json as js, pathlib as pl
        old_root, old_collect = C.ROOT, C.collect_source
        try:
            C.ROOT = pl.Path(tempfile.mkdtemp())
            (C.ROOT / "collector").mkdir()
            (C.ROOT / "collector" / "sources.json").write_text(js.dumps({"lookback_hours": 48, "sources": [
                {"id": "bad", "check": "x", "route": "r", "scope_note": "s", "url": "u", "axes": ["published"], "enabled": True},
                {"id": "good", "check": "y", "route": "r", "scope_note": "s", "url": "u", "axes": ["published"], "enabled": True}]}))
            def fake(src, lb):
                if src["id"] == "bad":
                    raise RuntimeError("boom")
                return {"id": "good", "axes": {"published": {"oldest_proven": "t", "blocker": None}}}, []
            C.collect_source = fake
            C.main()
            d = js.loads((C.ROOT / "receipts" / "latest.json").read_text())
            self.assertEqual([s["id"] for s in d["sources"]], ["bad", "good"])
            self.assertTrue(d["sources"][0]["axes"]["published"]["blocker"].startswith("collector_error: RuntimeError"))
        finally:
            C.ROOT, C.collect_source = old_root, old_collect


class Cisco(unittest.TestCase):
    def feed(self, items):
        its = "".join(f"<item><title>t</title><link>https://sec.cloudapps.cisco.com/x/{g}?vs=1</link><description>d</description>"
                      f"<pubDate>{d}</pubDate><pubVersion>{v}</pubVersion><guid>https://sec.cloudapps.cisco.com/x/{g}</guid></item>"
                      for g, d, v in items)
        return page(f'<?xml version="1.0"?><rss version="2.0"><channel>{its}</channel></rss>'.encode())

    def test_ordered_by_version_time(self):
        p = self.feed([("a", "2026-12-17 20:53:21.0", "1.12"), ("b", "2026-12-16 16:00:00.0", "1.0"), ("c", "2026-10-07 16:00:00.0", "1.0")])
        r = p["rows"][0]
        self.assertEqual((r["time_naive"], r["version"], r["revised_latest_utc"]), ("2026-12-17T20:53:21", "1.12", "2026-12-18T08:53:21Z"))
        a = C.naive_time_axes([p], ["revised", "published"])
        for ax in ("revised", "published"):
            self.assertEqual((a[ax]["oldest_proven"], a[ax]["blocker"], a[ax]["rows_in_chain"]), ("2026-10-08T04:00:00Z", None, 3))

    def test_blockers(self):
        a = C.naive_time_axes([self.feed([("a", "2026-12-16 16:00:00.0", "1.0"), ("b", "2026-12-17 16:00:00.0", "1.0")])], ["revised"])
        self.assertEqual(a["revised"]["blocker"], "not_ordered_by_time")
        a = C.naive_time_axes([self.feed([("a", "Thu, 17 Dec 2026 11:31:50 GMT", "1.0")])], ["revised"])
        self.assertEqual(a["revised"]["blocker"], "rows_without_naive_time")

    def test_cet_and_cest(self):
        self.assertEqual(C.iso(C.parse_time("Thu, 17 Dec 2026 11:31:50 CET")), "2026-12-17T10:31:50Z")
        self.assertEqual(C.iso(C.parse_time("Thu, 22 Oct 2026 11:14:22 CEST")), "2026-10-22T09:14:22Z")
        self.assertIsNone(C.parse_naive("Thu, 17 Dec 2026 11:31:50 CET"))


class WpAndProbe(unittest.TestCase):
    def test_wp_rest_rows(self):
        b = b'[{"id": 2, "date_gmt": "2026-12-18T15:00:21", "modified_gmt": "2026-12-19T10:00:00", "link": "https://unit42.paloaltonetworks.com/a/", "title": {"rendered": "A"}},' \
            b' {"id": 1, "date_gmt": "2026-12-10T09:00:00", "modified_gmt": "2026-12-10T09:00:00", "link": "https://unit42.paloaltonetworks.com/b/", "title": {"rendered": "B"}}]'
        p = C.parse_wp_rest(b)
        self.assertEqual([(r["id"], r["published"], r["updated"]) for r in p["rows"]],
                         [("2", "2026-12-18T15:00:21Z", "2026-12-19T10:00:00Z"), ("1", "2026-12-10T09:00:00Z", "2026-12-10T09:00:00Z")])
        a = C.split_axes([{"retrieved_at": "2026-12-21T15:00:00.000Z", "rows": p["rows"]}], ["published", "updated"])
        self.assertEqual((a["published"]["oldest_proven"], a["updated"]["oldest_proven"]), ("2026-12-10T09:00:00Z", "2026-12-10T09:00:00Z"))

    def test_wp_rest_rejects_other_shapes(self):
        for bad in (b'{"code": "rest_forbidden"}', b'[1, 2]', b'not json'):
            with self.assertRaises((ValueError, TypeError)):
                C.parse_wp_rest(bad)

    def test_probe_keeps_raw_and_never_credits(self):
        body = b"Path,Date\nfoo,2026-12-21\n"
        def fake(url):
            return {"request_url": url, "status": 200, "final_url": url, "retrieved_at": "2026-12-21T15:00:00.000Z",
                    "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(), "_body": body}
        orig = C.fetch
        C.fetch = fake
        try:
            rec, raws = C.collect_source({"id": "p", "check": "msrc", "route": "r", "scope_note": "s", "url": "u",
                                          "axes": ["probe"], "mode": "probe", "max_pages": 1}, 48)
        finally:
            C.fetch = orig
        self.assertEqual(rec["axes"]["probe"]["blocker"], "probe_only")
        self.assertEqual(raws, [(hashlib.sha256(body).hexdigest(), body)])

    def test_new_routes_are_exact(self):
        self.assertTrue(C.allowed_feed_url("https://unit42.paloaltonetworks.com/wp-json/wp/v2/posts?orderby=modified"))
        self.assertTrue(C.allowed_feed_url("https://msrc.microsoft.com/csaf/vex/changes.csv"))
        self.assertTrue(C.allowed_feed_url("https://support.apple.com/en-us/100100"))   # v1.5.0: Apple index
        self.assertFalse(C.allowed_feed_url("https://msrc.microsoft.com/csaf/vex/other.csv"))
        self.assertFalse(C.allowed_feed_url("https://unit42.paloaltonetworks.com/wp-json/wp/v2/users"))


class MsrcIndex(unittest.TestCase):
    def csv(self, rows, bom=True):
        body = "".join(f'"{p}","{t}"\n' for p, t in rows).encode()
        return (b"\xef\xbb\xbf" + body) if bom else body

    def test_excerpt_is_exact_prefix_and_stops_after_lookback(self):
        rows = [(f"2026/msrc_cve-2026-{i}.json", f"2026-12-{21 - i // 100:02d}T01:00:00Z") for i in range(600)]
        body = self.csv(rows)
        ex, parsed = C.csv_index_excerpt(body, "2026-12-21T02:00:00.000Z", 48, min_rows=200)
        self.assertTrue(body.startswith(ex))
        self.assertLess(len(ex), len(body))
        self.assertTrue(parsed[-1]["time_utc"] < "2026-12-19T02:00:00Z")
        self.assertTrue(all(p["time_utc"] >= "2026-12-19T01:00:00Z" for p in parsed[:-1]))

    def test_axes_with_slack(self):
        rows = [{"id": "a", "time_utc": "2026-12-17T08:00:00Z"}, {"id": "b", "time_utc": "2026-12-10T08:00:00Z"}]
        a = C.slack_time_axes([{"retrieved_at": "2026-12-21T02:00:00.000Z", "rows": rows}], ["revised", "published"], 24)
        self.assertEqual((a["revised"]["oldest_proven"], a["published"]["blocker"]), ("2026-12-11T08:00:00Z", None))
        self.assertEqual(rows[0]["revised_latest_utc"], "2026-12-18T08:00:00Z")

    def test_blockers(self):
        bad = [{"id": "a", "time_utc": "2026-12-10T08:00:00Z"}, {"id": "b", "time_utc": "2026-12-17T08:00:00Z"}]
        self.assertEqual(C.slack_time_axes([{"retrieved_at": "x", "rows": bad}], ["revised"], 0)["revised"]["blocker"], "not_ordered_by_time")
        with self.assertRaises(ValueError):
            C.csv_index_excerpt(b'"a","b","c"\n', "2026-12-21T02:00:00.000Z", 48)



class LatestChangeAndSitemap(unittest.TestCase):
    def test_cert_eu_latest_version_order_proves_both_axes(self):
        b = rss([("a", "Mon, 21 Dec 2026 16:48:57 CET"), ("b", "Thu, 17 Dec 2026 11:31:02 CET"), ("c", "Thu, 12 Nov 2026 18:20:53 CET")])
        a = C.latest_change_axes([page(b, "2026-12-21T16:10:00.000Z")], ["published", "revised"])
        self.assertEqual((a["published"]["oldest_proven"], a["revised"]["oldest_proven"]), ("2026-11-12T17:20:53Z", "2026-11-12T17:20:53Z"))
        self.assertIsNone(a["revised"]["blocker"])

    def test_cert_eu_blockers(self):
        unordered = rss([("a", "Thu, 17 Dec 2026 11:31:02 CET"), ("b", "Mon, 21 Dec 2026 16:48:57 CET")])
        self.assertEqual(C.latest_change_axes([page(unordered)], ["revised"])["revised"]["blocker"], "not_ordered_by_time")
        dup = rss([("a", "Mon, 21 Dec 2026 16:48:57 CET"), ("a", "Thu, 17 Dec 2026 11:31:02 CET")])
        self.assertEqual(C.latest_change_axes([page(dup)], ["revised"])["revised"]["blocker"], "missing_or_duplicate_row_id")
        nozone = rss([("a", "2026-12-21 16:48:57")])
        self.assertEqual(C.latest_change_axes([page(nozone)], ["revised"])["revised"]["blocker"], "rows_without_time")

    def sm_fetch(self, docs, lm="Mon, 21 Dec 2026 16:00:01 GMT"):
        def fake(url):
            body = docs[url]
            return {"request_url": url, "status": 200, "final_url": url, "retrieved_at": "2026-12-21T16:14:00.000Z",
                    "last_modified": lm if not isinstance(lm, dict) else lm.get(url),
                    "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(), "_body": body}
        return fake

    SRC = {"id": "n", "check": "ncsc_uk", "route": "r", "scope_note": "s", "url": "https://www.ncsc.gov.uk/sitemap.xml",
           "axes": ["published", "revised"], "mode": "sitemap_lastmod", "path_prefix": "/news/", "max_pages": 10}
    IDX = (b'<?xml version="1.0"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
           b'<sitemap><loc>https://www.ncsc.gov.uk/sitemap.xml?page=1</loc></sitemap></sitemapindex>')

    def urlset(self, urls):
        us = "".join(f"<url><loc>{l}</loc>" + (f"<lastmod>{m}</lastmod>" if m else "") + "</url>" for l, m in urls)
        return f'<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{us}</urlset>'.encode()

    def run_sm(self, docs, lm="Mon, 21 Dec 2026 16:00:01 GMT"):
        orig, sleep = C.fetch, C.time.sleep
        C.fetch, C.time.sleep = self.sm_fetch(docs, lm), (lambda s: None)
        try:
            return C.collect_source(dict(self.SRC), 48)
        finally:
            C.fetch, C.time.sleep = orig, sleep

    def test_sitemap_head_is_generation_time_and_scope_is_kept(self):
        docs = {self.SRC["url"]: self.IDX, "https://www.ncsc.gov.uk/sitemap.xml?page=1": self.urlset([
            ("https://www.ncsc.gov.uk/news/a", "2026-12-10T15:35:28+00:00"),
            ("https://www.ncsc.gov.uk/blogs/b", "2026-12-16T14:13:34+00:00"),
            ("https://www.ncsc.gov.uk/news/c", "2025-07-22T09:44:33+01:00")])}
        rec, raws = self.run_sm(docs)
        a = rec["axes"]["revised"]
        self.assertEqual((a["head_retrieved_at"], a["oldest_proven"], a["blocker"], a["rows_in_chain"]),
                         ("2026-12-21T16:00:01Z", "2026-12-19T16:00:01Z", None, 2))
        self.assertEqual(rec["pages"][1]["rows"][1]["lastmod"], "2025-07-22T08:44:33Z")
        self.assertEqual(rec["pages"][1]["rows_total"], 3)
        self.assertEqual(len(raws), 2)

    def test_sitemap_blockers(self):
        p1 = "https://www.ncsc.gov.uk/sitemap.xml?page=1"
        nolm = {self.SRC["url"]: self.IDX, p1: self.urlset([("https://www.ncsc.gov.uk/news/a", None)])}
        self.assertEqual(self.run_sm(nolm)[0]["axes"]["published"]["blocker"], "rows_without_lastmod")
        good = {self.SRC["url"]: self.IDX, p1: self.urlset([("https://www.ncsc.gov.uk/news/a", "2026-12-10T15:35:28+00:00")])}
        self.assertEqual(self.run_sm(good, lm={self.SRC["url"]: "Mon, 21 Dec 2026 16:00:01 GMT"})[0]["axes"]["published"]["blocker"],
                         "no_generation_time")
        other = (b'<?xml version="1.0"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                 b'<sitemap><loc>https://www.ncsc.gov.uk/other.xml</loc></sitemap></sitemapindex>')
        self.assertEqual(self.run_sm({self.SRC["url"]: other})[0]["axes"]["published"]["blocker"],
                         "continuation_leaves_authorized_feed_scope")
        notidx = {self.SRC["url"]: self.urlset([("https://www.ncsc.gov.uk/news/a", "2026-12-10T15:35:28+00:00")])}
        self.assertTrue(self.run_sm(notidx)[0]["axes"]["published"]["blocker"].startswith("page_error: parse:"))
        none = {self.SRC["url"]: self.IDX, p1: self.urlset([("https://www.ncsc.gov.uk/blogs/a", "2026-12-10T15:35:28+00:00")])}
        self.assertEqual(self.run_sm(none)[0]["axes"]["published"]["blocker"], "no_rows_in_scope")

    def test_sitemap_head_never_after_retrieval(self):
        p1 = "https://www.ncsc.gov.uk/sitemap.xml?page=1"
        docs = {self.SRC["url"]: self.IDX, p1: self.urlset([("https://www.ncsc.gov.uk/news/a", "2026-12-10T15:35:28+00:00")])}
        rec, _ = self.run_sm(docs, lm={self.SRC["url"]: "Mon, 21 Dec 2026 17:00:01 GMT", p1: "Mon, 21 Dec 2026 15:00:01 GMT"})
        self.assertEqual(rec["axes"]["published"]["head_retrieved_at"], "2026-12-21T15:00:01Z")

    def test_cisa_index_links_and_v14_routes(self):
        body = b'"2026/icsa-26-351-09.json","2026-12-18T00:00:00.000000Z"\n"2026/icsa-26-351-08.json","2026-12-17T06:00:00.000000Z"\n'
        ex, rows = C.csv_index_excerpt(body, "2026-12-21T16:00:00.000Z", 48, min_rows=1,
                                       link_base="https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/")
        self.assertEqual(rows[0]["link"], "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/2026/icsa-26-351-09.json")
        self.assertEqual(rows[0]["time_utc"], "2026-12-18T00:00:00Z")
        self.assertTrue(C.allowed_feed_url("https://www.ncsc.gov.uk/sitemap.xml?page=2"))
        self.assertTrue(C.allowed_feed_url("https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/changes.csv"))
        self.assertTrue(C.allowed_feed_url("https://www.cyber.gov.au/rss/alerts"))
        self.assertFalse(C.allowed_feed_url("https://raw.githubusercontent.com/cisagov/CSAF/develop/README.md"))
        self.assertFalse(C.allowed_feed_url("https://www.ncsc.gov.uk/news/a"))
        self.assertFalse(C.allowed_feed_url("https://www.cyber.gov.au/rss/news"))


class AppleAndCisaInventory(unittest.TestCase):
    IDX = (b'<table><tr><th>Name</th><th>Available for</th><th>Release date</th></tr>'
           b'<tr><td><a href="https://support.apple.com/en-us/150281">iOS 27.3.1</a></td><td>iPhone</td><td>21 Dec 2026</td></tr>'
           b'<tr><td>visionOS 3.1 <br>This update has no published CVE entries.</td><td>Vision</td><td>20 Dec 2026</td></tr>'
           b'<tr><td><a href="/en-us/150100">macOS 27.2</a></td><td>Mac</td><td>09 Jan 2024</td></tr></table>')
    NOTE = lambda d: (b"<html><time class='x' dateTime=" + d.encode() + b"itemprop='datePublished'>" + d.encode() + b"</time></html>")

    def fake(self, docs):
        def f(url):
            body = docs.get(url)
            if body is None:
                return {"request_url": url, "status": 404, "retrieved_at": "2026-12-22T08:00:01.000Z", "error": "HTTP 404",
                        "bytes": 0, "sha256": None, "_body": b""}
            return {"request_url": url, "status": 200, "final_url": url, "retrieved_at": "2026-12-22T08:00:00.000Z",
                    "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(), "_body": body}
        return f

    def run_with(self, fn, src, docs):
        orig, sleep = C.fetch, C.time.sleep
        C.fetch, C.time.sleep = self.fake(docs), (lambda s: None)
        try:
            return fn(src, 48)
        finally:
            C.fetch, C.time.sleep = orig, sleep

    ASRC = {"id": "a", "check": "apple_security", "route": "r", "scope_note": "s", "url": "https://support.apple.com/en-us/100100",
            "axes": ["published", "revised"], "mode": "apple_releases"}

    def test_apple_index_and_notes(self):
        docs = {self.ASRC["url"]: self.IDX,
                "https://support.apple.com/en-us/150281": AppleAndCisaInventory.NOTE("December 21, 2026"),
                "https://support.apple.com/en-us/150100": AppleAndCisaInventory.NOTE("March 4, 2026")}
        rec, raws = self.run_with(C.collect_source, self.ASRC, docs)
        a = rec["axes"]
        self.assertEqual((a["published"]["blocker"], a["revised"]["blocker"]), (None, None))
        self.assertEqual(a["revised"]["oldest_proven"], "2026-12-20T08:00:00Z")
        idx_rows = rec["pages"][0]["rows"]
        self.assertEqual([r["published_latest_utc"] for r in idx_rows], ["2026-12-23T00:00:00Z", "2026-12-22T00:00:00Z", "2024-01-11T00:00:00Z"])
        self.assertEqual(idx_rows[1]["id"], "visionOS 3.1 This update has no published CVE entries.|2026-12-20")
        self.assertEqual(len(rec["pages"]), 2)
        bundle = rec["pages"][1]
        self.assertEqual(bundle["rows"][1], {"id": "https://support.apple.com/en-us/150100", "revised": "2026-03-04T00:00:00Z",
                                             "revised_latest_utc": "2026-03-06T00:00:00Z"})
        self.assertEqual(len(raws), 2)
        self.assertEqual(raws[1][0], bundle["sha256"])
        self.assertEqual(hashlib.sha256(raws[1][1]).hexdigest(), bundle["sha256"])
        rec2 = C.json.loads(raws[1][1])["pages"][1]
        full = AppleAndCisaInventory.NOTE("March 4, 2026")
        self.assertEqual(rec2["sha256"], hashlib.sha256(full).hexdigest())
        self.assertEqual(full[rec2["excerpt_offset"]:].decode().startswith(rec2["excerpt"]), True)
        self.assertEqual(rec2["excerpt"], "dateTime=March 4, 2026itemprop='datePublished'")

    def test_apple_missing_note_blocks_revised_only(self):
        docs = {self.ASRC["url"]: self.IDX, "https://support.apple.com/en-us/150281": AppleAndCisaInventory.NOTE("December 21, 2026")}
        rec, _ = self.run_with(C.collect_source, self.ASRC, docs)
        self.assertIsNone(rec["axes"]["published"]["blocker"])
        self.assertEqual(rec["axes"]["revised"]["blocker"], "note_pages_failed: 1 of 2")
        bad = dict(docs); bad["https://support.apple.com/en-us/150100"] = b"<html>no date</html>"
        rec, _ = self.run_with(C.collect_source, self.ASRC, bad)
        self.assertEqual(rec["axes"]["revised"]["blocker"], "note_pages_failed: 1 of 2")
        rec, _ = self.run_with(C.collect_source, self.ASRC, {self.ASRC["url"]: b"<table><tr><td>x</td></tr></table>"})
        self.assertTrue(rec["axes"]["published"]["blocker"].startswith("index_error: parse:"))

    CSRC = {"id": "c", "check": "cisa_non_kev", "route": "r", "scope_note": "s", "url": "https://www.cisa.gov/cybersecurity-advisories/alerts.xml",
            "feeds": ["https://www.cisa.gov/cybersecurity-advisories/alerts.xml"], "axes": ["published", "revised"],
            "mode": "cisa_feeds_and_pages"}

    def cisa_feed(self, items):
        it = "".join(f"<item><title>{t}</title><link>{l}</link><pubDate>{d}</pubDate><guid>{l}</guid></item>" for t, l, d in items)
        return f'<?xml version="1.0"?><rss version="2.0"><channel><title>x</title>{it}</channel></rss>'.encode()

    @staticmethod
    def cisa_page(release=None, revised=None):
        out = b"<html>"
        for label, d in (("Release Date", release), ("Last Revised", revised)):
            if d:
                out += (f'<div  class="c-field__label">{label}</div><div class="c-field__content">'
                        f'<time datetime="{d}T12:00:00Z">x</time></div>').encode()
        return out + b"</html>"

    def test_cisa_feed_and_pages(self):
        l1 = "https://www.cisa.gov/news-events/alerts/2026/12/18/cisa-releases-guidance"
        l2 = "https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-097a"
        docs = {self.CSRC["url"]: self.cisa_feed([("a", l1, "Fri, 18 Dec 2026 12:00:00 +0000"), ("b", l2, "Mon, 06 Apr 2026 12:00:00 +0000")]),
                l1: self.cisa_page("2026-12-18"), l2: self.cisa_page(None, "2026-07-22")}
        rec, raws = self.run_with(C.collect_source, self.CSRC, docs)
        a = rec["axes"]
        self.assertEqual((a["published"]["oldest_proven"], a["published"]["blocker"]), ("2026-04-07T06:00:00Z", None))
        self.assertEqual((a["revised"]["oldest_proven"], a["revised"]["blocker"]), ("2026-12-20T08:00:00Z", None))
        self.assertEqual(rec["pages"][1]["rows"][1]["revised_latest_utc"], "2026-07-24T00:00:00Z")
        self.assertEqual(rec["pages"][1]["kind"], "inventory_bundle")
        self.assertEqual([h for h, _ in raws], [rec["pages"][0]["sha256"], rec["pages"][1]["sha256"]])
        self.assertEqual(rec["pages"][0]["rows"][0]["published_latest_utc"], "2026-12-20T00:00:00Z")

    def test_cisa_blockers(self):
        l1 = "https://www.cisa.gov/news-events/alerts/2026/12/18/cisa-releases-guidance"
        unordered = {self.CSRC["url"]: self.cisa_feed([("a", l1, "Mon, 06 Apr 2026 12:00:00 +0000"), ("b", l1 + "-2", "Fri, 18 Dec 2026 12:00:00 +0000")])}
        rec, _ = self.run_with(C.collect_source, self.CSRC, unordered)
        self.assertEqual(rec["axes"]["published"]["blocker"], "feed_error: parse: not ordered by date")
        outside = {self.CSRC["url"]: self.cisa_feed([("a", "https://www.cisa.gov/news-events/ics-advisories/icsa-26-351-09", "Fri, 18 Dec 2026 12:00:00 +0000")])}
        rec, _ = self.run_with(C.collect_source, self.CSRC, outside)
        self.assertEqual(rec["axes"]["revised"]["blocker"], "item_pages_failed: 1 of 1")
        self.assertIsNone(rec["axes"]["published"]["blocker"])
        sameday = {self.CSRC["url"]: self.cisa_feed([("a", l1, "Tue, 22 Dec 2026 12:00:00 +0000")]), l1: self.cisa_page("2026-12-22")}
        rec, _ = self.run_with(C.collect_source, self.CSRC, sameday)
        self.assertEqual(rec["axes"]["published"]["blocker"], "no_complete_date_in_feed")

    def test_v15_routes(self):
        self.assertTrue(C.allowed_feed_url("https://support.apple.com/en-us/150281"))
        self.assertFalse(C.allowed_feed_url("https://support.apple.com/en-us/150281?x=1"))
        self.assertFalse(C.allowed_feed_url("https://support.apple.com/en-gb/150281"))
        self.assertTrue(C.allowed_feed_url("https://www.cisa.gov/news-events/analysis-reports/ar26-113a"))
        self.assertTrue(C.allowed_feed_url("https://www.cisa.gov/news-events/analysis-reports/ar23-250a-0"))
        self.assertFalse(C.allowed_feed_url("https://www.cisa.gov/news-events/analysis-reports/ar23-250a-x"))
        self.assertFalse(C.allowed_feed_url("https://www.cisa.gov/news-events/ics-advisories/icsa-26-351-09"))
        self.assertFalse(C.allowed_feed_url("https://www.cisa.gov/about"))


class V151Probes(unittest.TestCase):
    def test_probe_routes_are_exact(self):
        self.assertTrue(C.allowed_feed_url("https://www.csa.gov.sg/sitemap.xml"))
        self.assertTrue(C.allowed_feed_url("https://nca.gov.sa/en/cert/"))
        self.assertFalse(C.allowed_feed_url("https://nca.gov.sa/en/cert/8310/"))   # v1.6.0: list only
        self.assertFalse(C.allowed_feed_url("https://www.csa.gov.sg/alerts-and-advisories/alerts"))



class SingaporeAndSaudi(unittest.TestCase):
    def run_one(self, src, body, at="2026-12-22T10:10:31.000Z"):
        def fake(url):
            return {"request_url": url, "status": 200, "final_url": url, "retrieved_at": at, "bytes": len(body),
                    "sha256": hashlib.sha256(body).hexdigest(), "_body": body}
        orig = C.fetch
        C.fetch = fake
        try:
            return C.collect_source(src, 48)
        finally:
            C.fetch = orig

    CSA = {"id": "s", "check": "csa_sg", "route": "r", "scope_note": "n", "url": "https://www.csa.gov.sg/sitemap.xml",
           "axes": ["published", "revised"], "mode": "sitemap_urlset", "path_prefix": "/alerts-and-advisories/"}

    def urlset(self, urls):
        us = "".join(f"<url><loc>{l}</loc>" + (f"<lastmod>{m}</lastmod>" if m else "") + "</url>" for l, m in urls)
        return f'<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{us}</urlset>'.encode()

    def test_csa_urlset(self):
        body = self.urlset([("https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2026-186/", "2026-12-22T09:00:00.000Z"),
                            ("https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2022-008/", "2026-07-30T17:20:01.158Z"),
                            ("https://www.csa.gov.sg/resources/x/", "2026-12-22T08:03:34.026Z")])
        rec, raws = self.run_one(self.CSA, body)
        a = rec["axes"]["revised"]
        self.assertEqual((a["blocker"], a["oldest_proven"], a["rows_in_chain"]), (None, "2026-12-20T10:10:31Z", 1))
        self.assertEqual(rec["pages"][0]["rows_in_scope"], 2)
        self.assertEqual(rec["pages"][0]["rows"][0]["revised_latest_utc"], "2026-12-22T09:00:00Z")
        self.assertEqual(raws[0][1], body)

    def test_csa_blockers(self):
        nolm = self.urlset([("https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2026-186/", None)])
        self.assertEqual(self.run_one(self.CSA, nolm)[0]["axes"]["published"]["blocker"], "rows_without_lastmod")
        none = self.urlset([("https://www.csa.gov.sg/resources/x/", "2026-12-22T08:03:34.026Z")])
        self.assertEqual(self.run_one(self.CSA, none)[0]["axes"]["published"]["blocker"], "no_rows_in_scope")
        idx = (b'<?xml version="1.0"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
               b'<sitemap><loc>https://www.csa.gov.sg/sitemap.xml</loc></sitemap></sitemapindex>')
        self.assertTrue(self.run_one(self.CSA, idx)[0]["axes"]["published"]["blocker"].startswith("page_error: parse:"))

    NCA = {"id": "n", "check": "nca_sa", "route": "r", "scope_note": "n", "url": "https://nca.gov.sa/en/cert/",
           "axes": ["published", "revised"], "mode": "nca_list"}

    def nca_page(self, items, number=0):
        data = {"list": {"content": items, "number": number, "size": 6, "totalElements": 7708, "sort": {"sorted": True}}}
        inner = "6:" + C.json.dumps([["$", "$L23", None, data]], ensure_ascii=False, separators=(",", ":"))
        element = ("<script>self.__next_f.push([1," + C.json.dumps(inner, ensure_ascii=False) + "])</script>").encode()
        return b"<html><script>self.__next_f.push([1,\"x\"])</script>" + element + b"</html>", element

    def item(self, i, num, wd, lu):
        return {"id": i, "warningNumber": num, "warningDate": wd, "lastUpdatedAt": lu, "titleEn": "Synology Alert",
                "severityLevel": "HIGH", "visitCounter": 252}

    def test_nca_list(self):
        body, element = self.nca_page([self.item(8310, "2026-8154", "2026-12-22T07:25:52", "2026-12-22T07:27:08.129956"),
                                       self.item(8308, "2026-8153", "2026-12-21T21:50:49", "2026-12-21T21:53:07.22605")])
        rec, raws = self.run_one(self.NCA, body)
        p, a = rec["pages"][0], rec["axes"]
        self.assertEqual((a["published"]["blocker"], a["published"]["oldest_proven"]), (None, "2026-12-21T18:50:49Z"))
        self.assertEqual(a["revised"]["precision"], "time; listed_items_only")
        self.assertTrue(a["published"]["numbers_consecutive"])
        self.assertEqual(p["rows"][0]["revised"], "2026-12-22T04:27:08Z")
        self.assertEqual(p["rows"][0]["id"], "https://nca.gov.sa/en/cert/8310/")
        self.assertEqual(raws, [(hashlib.sha256(element).hexdigest(), element)])
        self.assertEqual(body[p["excerpt_offset"]:p["excerpt_offset"] + p["bytes"]], element)

    def test_nca_blockers(self):
        body, _ = self.nca_page([self.item(8308, "2026-8153", "2026-12-21T21:50:49", "2026-12-21T21:53:07"),
                                 self.item(8310, "2026-8154", "2026-12-22T07:25:52", "2026-12-22T07:27:08")])
        self.assertEqual(self.run_one(self.NCA, body)[0]["axes"]["published"]["blocker"], "not_ordered_by_published")
        body, _ = self.nca_page([self.item(8310, "2026-8154", "2026-12-22T07:25:52+03:00", "2026-12-22T07:27:08")])
        self.assertTrue(self.run_one(self.NCA, body)[0]["axes"]["published"]["blocker"].startswith("page_error: parse:"))
        body, _ = self.nca_page([self.item(8310, "2026-8154", "2026-12-22T07:25:52", "2026-12-22T07:27:08")], number=1)
        self.assertTrue(self.run_one(self.NCA, body)[0]["axes"]["published"]["blocker"].startswith("page_error: parse:"))
        self.assertTrue(self.run_one(self.NCA, b"<html></html>")[0]["axes"]["published"]["blocker"].startswith("page_error: parse:"))
