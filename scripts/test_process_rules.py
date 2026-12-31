import tempfile
import unittest
from pathlib import Path

from process_rules import process_domain_rules, process_ipcidr_rules, render_lsr
from release import build_manifest, write_readme


class TestProcessRules(unittest.TestCase):
    def test_domain_exclude_covers_bare_prefix_and_subdomains(self):
        raw = [
            "steamusercontent.com",
            "+.steamusercontent.com",
            "images.steamusercontent.com",
            "+.cdn.steamusercontent.com",
            "+.steamcontent.com",
            "notsteamusercontent.com",
        ]
        result = process_domain_rules(raw, {"exclude": ["steamusercontent.com"]})
        self.assertEqual(result, ["+.steamcontent.com", "notsteamusercontent.com"])

    def test_domain_rewrite_and_include_and_dedup(self):
        raw = [
            "a.wns.windows.com",
            "b.wns.windows.com",
            "+.example.com",
            "sub.example.com",
        ]
        result = process_domain_rules(
            raw,
            {
                "rewrite": {"wns.windows.com": "+.wns.windows.com"},
                "include": ["custom.local"],
            },
        )
        self.assertEqual(result, ["+.example.com", "custom.local", "+.wns.windows.com"])

    def test_domain_rewrite_rejects_empty_replacement(self):
        with self.assertRaises(ValueError):
            process_domain_rules(["a.example.com"], {"rewrite": {"example.com": ""}})

    def test_ipcidr_merge_include_and_exclude(self):
        raw = ["10.0.0.0/25", "10.0.0.128/25", "invalid-line"]
        result = process_ipcidr_rules(
            raw,
            {
                "include": ["192.168.1.0/24"],
                "exclude": ["10.0.0.0/25"],
            },
        )
        self.assertEqual(result, ["10.0.0.128/25", "192.168.1.0/24"])

    def test_render_lsr_domain_and_ipcidr(self):
        domain_lsr = render_lsr(
            "domain",
            [
                "+.steamcontent.com",
                ".example.org",
                "dl.steam.ksyna.com",
                "*.cdn.example.com",
            ],
        )
        self.assertEqual(
            domain_lsr,
            [
                "DOMAIN-SUFFIX,steamcontent.com",
                "DOMAIN-SUFFIX,example.org",
                "DOMAIN,dl.steam.ksyna.com",
                "DOMAIN-WILDCARD,*.cdn.example.com",
            ],
        )

        ip_lsr = render_lsr("ipcidr", ["1.1.8.0/24", "2400:da00::/32"])
        self.assertEqual(
            ip_lsr,
            [
                "IP-CIDR,1.1.8.0/24",
                "IP-CIDR6,2400:da00::/32",
            ],
        )

    def test_release_splits_clash_and_loon_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            (out_dir / "clash").mkdir()
            (out_dir / "loon").mkdir()
            (out_dir / "clash" / "SteamCN.txt").write_text("+.steamcontent.com\n", encoding="utf-8")
            (out_dir / "clash" / "SteamCN.mrs").write_bytes(b"mrs-bytes")
            (out_dir / "loon" / "SteamCN.lsr").write_text(
                "DOMAIN-SUFFIX,steamcontent.com\n", encoding="utf-8"
            )

            config = {"tasks": {"SteamCN": {"src": ["https://example.com/steam.list"]}}}
            manifest = build_manifest(config, out_dir, "release", "clash", "loon")
            paths = [item["path"] for item in manifest["artifacts"]["SteamCN"]["files"]]
            self.assertEqual(
                paths,
                ["clash/SteamCN.txt", "clash/SteamCN.mrs", "loon/SteamCN.lsr"],
            )

            readme_path = out_dir / "README.md"
            write_readme(readme_path, manifest, "https://github.com/Jarv1s0/RuleList/raw/release")
            readme = readme_path.read_text(encoding="utf-8")
            self.assertIn(
                'url: "https://github.com/Jarv1s0/RuleList/raw/release/clash/SteamCN.mrs"',
                readme,
            )
            self.assertIn("path: ./ruleset/SteamCN.mrs", readme)
            self.assertIn(
                "RULE-SET,https://github.com/Jarv1s0/RuleList/raw/release/loon/SteamCN.lsr,POLICY",
                readme,
            )


if __name__ == "__main__":
    unittest.main()
