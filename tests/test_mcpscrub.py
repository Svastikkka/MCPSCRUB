import base64
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import mcpscrub  # noqa: E402

# Fake tokens built at runtime so this file never contains a real-looking secret.
GH = "ghp_" + "A1b2C3d4E5f6G7h8I9j0" * 2
OPENAI = "sk-proj-" + "Zq8Xw7Vu6Ts5Rr4Qp3On"
ANTHROPIC = "sk-ant-api03-" + "Mm9Nn8Bb7Vv6Cc5Xx4Zz"
BEARER = "Lk3Jh5Gf7Ds9Aq2Ws4Ed6Rf8Tg"


class ClassifyTests(unittest.TestCase):
    def test_known_patterns(self):
        self.assertEqual(mcpscrub.classify("X", GH)[0], "github_token")
        self.assertEqual(mcpscrub.classify("X", ANTHROPIC)[0], "anthropic_key")
        self.assertEqual(mcpscrub.classify("X", OPENAI)[0], "openai_key")

    def test_placeholders_ignored(self):
        for v in ["${GITHUB_TOKEN}", "${env:GITHUB_TOKEN}", "<your-token>", "your_api_key_here",
                  "op://vault/item/field", "", "xxxxxxxxxxxx", "changeme"]:
            self.assertIsNone(mcpscrub.classify("API_KEY", v), v)

    def test_real_world_false_positives(self):
        # Cases found by scanning 200 public MCP repos (scripts/scan_study.py).
        cases = [
            ("ANTHROPIC_API_KEY", "sk-ant-..."),
            ("LASTSEARCH_API_KEY", "ls_..."),
            ("ALGOVOI_API_KEY", "algv_..."),
            ("CIPHERTRUST_PASSWORD", "yourpassword"),
            ("MCP_HTTP_TOKEN", "replace-with-a-long-random-token"),
            ("KEYCLOAK_AUTH_REALM", "master"),
            ("POSTGRES_PASSWORD", "postgres"),
        ]
        for name, value in cases:
            self.assertIsNone(mcpscrub.classify(name, value), f"{name}={value}")

    def test_real_world_false_positives_round2(self):
        cases = [
            ("SUPABASE_JWT_SECRET", "fake-bench-secret-not-real-0123456789abcdef"),
            ("AUTH0_DOMAIN", "dev-4yl51qvnwwd6g7xe.us.auth0.com"),
            ("CLIENT_SECRET", "smart_db_client_secret"),
            ("OPENAI_API_KEY", "sandbox_a3f2e1b4c5d6_OPENAI_API_KEY"),
            ("CARBON_VOICE_API_KEY", "SUPER_SECRET"),
            ("RC_GATEWAY_MAX_TOKENS", "128000"),
            ("LITELLM_API_KEY", "sk-anything"),
            ("HASURA_GRAPHQL_ADMIN_SECRET", "nhost-admin-secret"),
            ("STORAGE_ACCESS_KEY", "minioaccesskey123"),
            ("CORE_API_KEY", "xyz123"),
            ("TOTP_SECRET_KEY", "YXV0aGJveC1sb2NhbC1kZXYtdG90cC1rZXktdjEhISE="),
            ("GOOGLE_AUTH_PRIVATE_KEY", "-----BEGIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----\\n"),
            ("DATABASE_URL", "postgresql://user:password@localhost:5432/app"),
            ("DATABASE_URL", "postgresql+psycopg://user:pass@host:5432/db"),
            ("OPENAI_API_KEY", "sk-proj-abc123xyzabc123xyzabc"),
        ]
        for name, value in cases:
            self.assertIsNone(mcpscrub.classify(name, value), f"{name}={value}")

    def test_local_db_url_ignored_remote_critical(self):
        self.assertIsNone(mcpscrub.classify("DATABASE_URL", "postgres://app:Xk29fLq8Wz@localhost:5432/app"))
        self.assertIsNone(mcpscrub.classify("DATABASE_URL", "postgresql+psycopg://app:app@localhost:5432/app"))
        hit = mcpscrub.classify("DATABASE_URL", "postgres://app:Xk29fLq8Wz@prod-db.acme-internal.net:5432/app")
        self.assertEqual((hit[0], hit[2]), ("db_url", "critical"))
        hit = mcpscrub.classify("DATABASE_URL", "postgresql+asyncpg://app:Xk29fLq8Wz@prod-db.acme-internal.net/app")
        self.assertEqual(hit[0], "db_url")

    def test_real_world_false_positives_round3(self):
        cases = [
            ("MCP_TOKEN", "local-stdio"),
            ("GITHUB_TOKEN", "automatically-provided-by-github"),
            ("LITELLM_MASTER_KEY", "sk-acme-internal-master"),
            ("bearer_token_env_var", "ACME_PRO_API_KEY"),
            ("VITE_APP_DEFAULT_LOGIN_PASSWORD", "admin123"),
            ("GIT_AUTHOR_EMAIL", "bot-7f3a9c@acme-mail.dev"),
        ]
        for name, value in cases:
            self.assertIsNone(mcpscrub.classify(name, value), f"{name}={value}")

    def test_real_world_false_positives_round4(self):
        cases = [
            ("GITHUB_TOKEN", "ENC[AES256_GCM,data:Zm9vYmFyYmF6,iv:Q2hhbmdl,tag:TWVQbGVh,type:str]"),
            ("APP_SECRET", "s3cret"),
            ("DATABASE_URI", "postgresql://localhost:5432/postgres?user=postgres&password=postgres"),
            ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7STAGING"),
            ("AWS_SECRET_ACCESS_KEY", "staging-wJalrXUtnFEMI/K7MDENG"),
            ("DB_PASSWORD", "Staging_Billing_2025"),
        ]
        for name, value in cases:
            self.assertIsNone(mcpscrub.classify(name, value), f"{name}={value}")

    def test_fake_marked_values_ignored_in_every_rule(self):
        self.assertIsNone(mcpscrub.classify("GEMINI_API_KEY", "AIza" + "FAKE" * 8 + "123"))
        self.assertIsNone(mcpscrub.classify("Authorization", "Bearer FAKE-acme-token-0003"))
        self.assertIsNone(mcpscrub.classify("serverUrl", "https://mcp.acme.dev/sse?api_key=FAKEKEY000000009"))

    def test_firebase_key_ignored_google_key_caught(self):
        key = "AIza" + ("Xk29fLq8Wz" * 4)[:35]
        self.assertIsNone(mcpscrub.classify("VITE_FIREBASE_API_KEY", key))
        self.assertEqual(mcpscrub.classify("GOOGLE_MAPS_KEY", key)[0], "google_api_key")

    def test_uppercase_key_not_mistaken_for_env_name(self):
        hit = mcpscrub.classify("PAYMENTS_API_KEY", "SB_HQ7K2M9PX4RT8WZ3NB6HC1JD5FG0SAYLE2UV8QM3KT7RW")
        self.assertEqual(hit[0], "generic_secret")

    def test_sk_inside_other_vendor_key_is_not_openai(self):
        hit = mcpscrub.classify("Authorization", "Bearer ctx7sk-1b2c3d4e-5f6a-4b7c-8d9e-0f1a2b3c4d5e")
        self.assertEqual(hit[0], "auth_header")

    def test_supabase_demo_and_anon_jwts_ignored(self):
        def jwt(claims):
            enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
            return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc(claims)}.Q2hhbmdlTWVQbGVhc2VTaWc"
        self.assertIsNone(mcpscrub.classify("SUPABASE_SERVICE_ROLE_KEY", jwt({"iss": "supabase-demo", "role": "service_role"})))
        self.assertIsNone(mcpscrub.classify("SUPABASE_ANON_KEY", jwt({"iss": "supabase", "role": "anon"})))
        hit = mcpscrub.classify("SUPABASE_SERVICE_ROLE_KEY", jwt({"iss": "supabase", "ref": "abcdefghijklmnop", "role": "service_role"}))
        self.assertEqual(hit[0], "jwt")

    def test_templates_report_only_provider_keys(self):
        tmp = Path(tempfile.mkdtemp())
        p = tmp / ".env.example.ci"
        p.write_text(f"WEAVIATE_API_KEY=Q8vLw3NzR7tYp2KxM5bJ4hTc\nDB_PASSWORD=techdemo\nGITHUB_TOKEN={GH}\n")
        self.assertEqual([f.rule_id for f in mcpscrub.scan_file(p, "auto")], ["github_token"])

    def test_env_named_non_env_files_skipped(self):
        tmp = Path(tempfile.mkdtemp())
        p = tmp / ".env.local.html"
        p.write_text(f"<pre>GITHUB_TOKEN={GH}</pre>\n")
        self.assertEqual(mcpscrub.scan_file(p, "auto"), [])

    def test_real_private_key_caught(self):
        body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7" * 2
        hit = mcpscrub.classify("KEY", f"-----BEGIN PRIVATE KEY-----\\n{body}\\n-----END PRIVATE KEY-----")
        self.assertEqual(hit[0], "private_key")

    def test_dotenv_inline_comments(self):
        self.assertEqual(mcpscrub.parse_dotenv_value('"" # replace with your key'), "")
        self.assertEqual(mcpscrub.parse_dotenv_value('""   # openssl rand -base64 32'), "")
        self.assertEqual(mcpscrub.parse_dotenv_value("abc123 # note"), "abc123")
        self.assertEqual(mcpscrub.parse_dotenv_value("'quoted # not a comment'"), "quoted # not a comment")

    def test_real_secret_still_caught_in_template(self):
        tmp = Path(tempfile.mkdtemp())
        p = tmp / ".env.example"
        p.write_text(f"GITHUB_TOKEN={GH}\nOPENAI_API_KEY=sk-...\n")
        found = mcpscrub.scan_file(p, "auto")
        self.assertEqual([f.rule_id for f in found], ["github_token"])
        self.assertEqual(found[0].severity, "critical")

    def test_non_secret_names(self):
        self.assertIsNone(mcpscrub.classify("AUTH_URL", "https://example.org/auth"))
        self.assertIsNone(mcpscrub.classify("TOKEN_FILE", "/home/me/token.json"))

    def test_header_and_url(self):
        self.assertEqual(mcpscrub.classify("Authorization", f"Bearer {BEARER}")[3], BEARER)
        hit = mcpscrub.classify("url", f"https://mcp.example.com/sse?api_key={BEARER}")
        self.assertEqual(hit[0], "url_query_secret")


class RefStyleTests(unittest.TestCase):
    def style(self, *parts):
        return mcpscrub.ref_style_for(Path(*parts), "auto")

    def test_claude_code(self):
        self.assertEqual(self.style("repo", ".mcp.json"), "${{{}}}")
        self.assertEqual(self.style("home", ".claude.json"), "${{{}}}")

    def test_cursor(self):
        self.assertEqual(self.style("repo", ".cursor", "mcp.json"), "${{env:{}}}")
        self.assertEqual(self.style("home", ".cursor", "mcp.json"), "${{env:{}}}")

    def test_vscode(self):
        self.assertEqual(self.style("repo", ".vscode", "mcp.json"), "${{env:{}}}")
        self.assertEqual(self.style("Library", "Application Support", "Code", "User", "mcp.json"), "${{env:{}}}")
        self.assertEqual(self.style("home", ".copilot", "mcp-config.json"), "${{{}}}")

    def test_gemini(self):
        self.assertEqual(self.style("home", ".gemini", "settings.json"), "${{{}}}")

    def test_windsurf(self):
        self.assertEqual(self.style("home", ".config", "devin", "mcp_config.json"), "${{env:{}}}")
        self.assertIsNone(self.style("home", ".codeium", "windsurf", "mcp_config.json"))

    def test_report_only_clients(self):
        self.assertIsNone(self.style("Library", "Application Support", "Claude", "claude_desktop_config.json"))
        self.assertIsNone(self.style("home", ".codex", "config.toml"))

    def test_override(self):
        self.assertEqual(mcpscrub.ref_style_for(Path("claude_desktop_config.json"), "dollar"), "${{{}}}")
        self.assertEqual(mcpscrub.ref_style_for(Path(".mcp.json"), "env"), "${{env:{}}}")


class ScanAndFixTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=False)
        (self.root / ".cursor").mkdir()
        self.cfg = self.root / ".cursor" / "mcp.json"
        self.cfg.write_text(
            "{\n"
            "  // Cursor allows comments\n"
            '  "mcpServers": {\n'
            '    "github": {"command": "npx", "args": ["-y", "server-github"],\n'
            f'               "env": {{"GITHUB_TOKEN": "{GH}", "SAFE": "${{env:OTHER}}"}}}},\n'
            '    "remote": {"url": "https://mcp.example.com/sse",\n'
            f'               "headers": {{"Authorization": "Bearer {BEARER}"}}}},\n'
            '    "llm": {"command": "llm-mcp", "args": ["--api-key", "' + OPENAI + '"]},\n'
            "  }\n"
            "}\n",
            encoding="utf-8",
        )
        self.cwd = os.getcwd()
        os.chdir(self.root)

    def tearDown(self):
        os.chdir(self.cwd)
        self.tmp.cleanup()

    def test_scan_finds_three(self):
        findings = mcpscrub.scan_file(self.cfg, "auto")
        rules = sorted(f.rule_id for f in findings)
        self.assertEqual(rules, ["auth_header", "github_token", "openai_key"])
        self.assertTrue(all(f.fixable for f in findings))
        self.assertTrue(all(GH not in json.dumps(f.public()) for f in findings))

    def test_fix_rewrites_and_moves_secrets(self):
        code = mcpscrub.main([".", "--fix", "--format", "json", "-o", "r.json"])
        self.assertEqual(code, 0)
        text = self.cfg.read_text(encoding="utf-8")
        self.assertNotIn(GH, text)
        self.assertNotIn(OPENAI, text)
        self.assertIn('"${env:GITHUB_TOKEN}"', text)
        self.assertIn("Bearer ${env:REMOTE_AUTHORIZATION}", text)
        self.assertIn("// Cursor allows comments", text)  # formatting preserved
        env = self.cfg.parent / mcpscrub.ENV_FILE_NAME
        self.assertIn(GH, env.read_text())
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(env.stat().st_mode), 0o600)
        self.assertEqual(mcpscrub.scan_file(self.cfg, "auto"), [])

    def test_dry_run_does_not_write_and_masks(self):
        before = self.cfg.read_text(encoding="utf-8")
        mcpscrub.main([".", "--dry-run", "--format", "json", "-o", "r.json"])
        self.assertEqual(before, self.cfg.read_text(encoding="utf-8"))

    def test_claude_desktop_not_auto_fixable(self):
        p = self.root / "claude_desktop_config.json"
        p.write_text(json.dumps({"mcpServers": {"gh": {"command": "x", "env": {"T": GH}}}}))
        f = mcpscrub.scan_file(p, "auto")
        self.assertEqual(len(f), 1)
        self.assertFalse(f[0].fixable)
        self.assertTrue(mcpscrub.scan_file(p, "dollar")[0].fixable)

    def test_dotenv_not_ignored_flagged_ignored_skipped(self):
        envf = self.root / ".env"
        envf.write_text(f"GITHUB_TOKEN={GH}\n")
        self.assertEqual(len(mcpscrub.scan_file(envf, "auto")), 1)
        (self.root / ".gitignore").write_text(".env\n")
        self.assertEqual(mcpscrub.scan_file(envf, "auto"), [])

    def test_claude_code_remote_names_avoid_credentials(self):
        p = self.root / ".mcp.json"
        p.write_text(json.dumps({"mcpServers": {
            "anthropic": {"type": "http", "url": "https://mcp.example.com/mcp",
                          "headers": {"Authorization": f"Bearer {BEARER}"}},
            "shared": {"type": "http", "url": "https://mcp.example.com/mcp",
                       "headers": {"x-api-key": ANTHROPIC}},
            "local": {"command": "x", "env": {"ANTHROPIC_API_KEY": ANTHROPIC, "GITHUB_TOKEN": GH}},
        }}))
        names = {f.secret: f.env_var for f in mcpscrub.scan_file(p, "auto")}
        self.assertEqual(names[BEARER], "MCPSCRUB_ANTHROPIC_AUTHORIZATION")
        self.assertTrue(names[ANTHROPIC].startswith("MCPSCRUB_"))
        self.assertEqual(names[GH], "GITHUB_TOKEN")

    def test_cursor_remote_names_unchanged(self):
        f = [x for x in mcpscrub.scan_file(self.cfg, "auto") if x.rule_id == "auth_header"]
        self.assertEqual(f[0].env_var, "REMOTE_AUTHORIZATION")

    def test_sarif_valid(self):
        findings = mcpscrub.scan_file(self.cfg, "auto")
        sarif = json.loads(mcpscrub.render_sarif(findings))
        self.assertEqual(len(sarif["runs"][0]["results"]), 3)


if __name__ == "__main__":
    unittest.main()
