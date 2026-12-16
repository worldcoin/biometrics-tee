"""Local stand-in for KMS Sign and proof verification."""

from base64 import b64encode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json


class ProofServices(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))

        if self.path == "/api/v4/verify":
            self.respond({})
        elif self.path == "/" and self.headers.get("X-Amz-Target") == "TrentService.Sign":
            request = json.loads(body)
            if request.get("SigningAlgorithm") != "ML_DSA_SHAKE_256" or request.get("MessageType") != "RAW":
                self.send_error(400, "Expected raw ML-DSA signing request")
                return
            self.respond(
                {
                    "KeyId": request["KeyId"],
                    "Signature": b64encode(bytes(3309)).decode(),
                    "SigningAlgorithm": request["SigningAlgorithm"],
                },
                content_type="application/x-amz-json-1.1",
            )
        else:
            self.send_error(404)

    def respond(self, value, content_type="application/json"):
        body = json.dumps(value).encode()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8081), ProofServices).serve_forever()
