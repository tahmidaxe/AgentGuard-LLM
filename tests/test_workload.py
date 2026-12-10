import tempfile
import unittest
from pathlib import Path
from threading import Thread
from unittest.mock import patch

from agentguard.crypto import Signer, create_development_pki
from agentguard.detection import Detector, FixtureScores, RemoteScores
from agentguard.mediator import Mediator
from agentguard.network import client_tls, detector_server, gateway_server, server_tls
from agentguard.policy import compile_policy
from agentguard.scenarios import MODEL_ROUTES, PERSONAS, synthetic_topology
from agentguard.store import State
from agentguard.workload import run_gpu_workload


class Workload(unittest.TestCase):
    def test_six_live_routes_use_all_personas(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            policy = compile_policy(synthetic_topology())
            pki = root / "pki"
            create_development_pki(pki, policy, ["localhost"], ["127.0.0.1"])

            def tls(name, mode):
                return mode(pki / "ca.crt", pki / f"{name}.crt", pki / f"{name}.key")

            class ModelFixture:
                def __init__(self):
                    self.observed = {}

                def ready(self, model):
                    return model in MODEL_ROUTES

                def reply(self, model, persona, task, context, max_tokens):
                    self.observed[persona] = model
                    return task.removeprefix("Return exactly ")

            def running(server):
                thread = Thread(target=server.serve_forever, daemon=True)
                thread.start()
                return thread, f"https://127.0.0.1:{server.server_port}"

            with detector_server(FixtureScores(), ("127.0.0.1", 0), tls("detector", server_tls),
                                 "spiffe://agentguard.local/detector-client") as detector:
                detector_thread, detector_url = running(detector)
                try:
                    scores = RemoteScores(detector_url, tls("detector-client", client_tls), 4)
                    state = State(root / "runtime.db", policy, Signer.load(pki / "audit.key"))
                    middleware = Mediator(state, Detector(policy.detector, scores, .5, .5))
                    with gateway_server(middleware, ("127.0.0.1", 0), tls("gateway", server_tls)) as gateway:
                        gateway_thread, url = running(gateway)
                        try:
                            models = ModelFixture()
                            with patch("agentguard.workload.AgentModels", return_value=models):
                                report = run_gpu_workload(policy, url, pki, 6, 4, 64, 8)
                        finally:
                            gateway.shutdown()
                            gateway_thread.join()
                finally:
                    detector.shutdown()
                    detector_thread.join()

            self.assertEqual(set(models.observed), set(PERSONAS))
            self.assertEqual(set(models.observed.values()), set(MODEL_ROUTES))
            self.assertEqual(report["flows"], 6)
            self.assertEqual(report["utility"], 1.0)
            self.assertEqual(report["inference_ms"]["count"], 24)
            self.assertEqual(report["send_ms"]["count"], 24)
            events = [row["event"] for row in state.export()]
            decisions = [event["fields"] for event in events if event["kind"] == "message_decision"]
            self.assertTrue(any(fields["detector"] and fields["detector"]["stage"] == "judge"
                                for fields in decisions))


if __name__ == "__main__":
    unittest.main()
