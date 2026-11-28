"""AI explainer against a mock Ollama server."""
import http.server
import json
import threading
import unittest

from helpers import Base, STEALER
from sentinel import llm


class _Mock(http.server.BaseHTTPRequestHandler):
    last = b""
    reply = {}
    status = []      # queue of HTTP status codes to return before succeeding
    calls = []

    def do_POST(self):
        _Mock.last = self.rfile.read(int(self.headers["Content-Length"]))
        _Mock.calls.append(json.loads(_Mock.last))
        if _Mock.status:
            self.send_response(_Mock.status.pop(0)); self.end_headers(); self.wfile.write(b"{}"); return
        out = json.dumps({"message": {"content": json.dumps(_Mock.reply)}}).encode()
        self.send_response(200); self.end_headers(); self.wfile.write(out)

    def log_message(self, *a):
        pass


class AIExplainer(Base):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.HTTPServer(("127.0.0.1", 0), _Mock)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.host = f"http://127.0.0.1:{cls.srv.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_ai_cannot_clear_malware_and_sees_no_file_content(self):
        _Mock.reply = {"summary": "fine", "likely_behavior": [], "false_positive_likelihood": "high",
                       "false_positive_reasoning": "", "recommended_action": "no_action"}
        p = self.write("evil_name.exe", STEALER)
        v = self.scanner().scan_path(p)
        e = llm.explain(v, host=self.host)
        self.assertEqual(e.recommended_action, "review_manually")
        self.assertEqual(v.verdict, "SUSPICIOUS")             # verdict untouched by the AI
        for leak in (b"telegram.org", b"evil_name", b"Login Data", b"wallet.dat"):
            self.assertNotIn(leak, _Mock.last)

    def test_model_not_installed_message(self):
        _Mock.status = [404]
        e = llm.explain(self.scanner().scan_bytes(b"x"), host=self.host)
        self.assertIn("ollama pull", e.error)       # 0.3 wrongly said "can't reach Ollama"

    def test_schema_and_think_sent_and_400_retry(self):
        _Mock.reply = {"summary": "ok", "likely_behavior": [], "false_positive_likelihood": "low",
                       "false_positive_reasoning": "", "recommended_action": "no_action"}
        _Mock.calls = []; _Mock.status = [400]      # model rejects the think option
        e = llm.explain(self.scanner().scan_bytes(b"x"), host=self.host)
        self.assertIsNone(e.error)
        self.assertEqual(_Mock.calls[0]["think"], False)
        self.assertIsInstance(_Mock.calls[0]["format"], dict)    # JSON schema, not just "json"
        self.assertNotIn("think", _Mock.calls[1])

    def test_ollama_down(self):
        e = llm.explain(self.scanner().scan_bytes(b"x"), host="http://127.0.0.1:1")
        self.assertIsNotNone(e.error)



if __name__ == "__main__":
    unittest.main()
