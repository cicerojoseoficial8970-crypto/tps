import unittest

from tps import knowledge


class KnowledgeTests(unittest.TestCase):
    def test_chunks_loaded(self):
        chunks = knowledge.load_chunks()
        self.assertGreater(len(chunks), 10)
        self.assertTrue(all(chunk.text.strip() for chunk in chunks))

    def test_tokens_normalize_accents(self):
        tokens = knowledge._tokens("autenticação configuração exposição")
        self.assertEqual(tokens, ["autenticacao", "configuracao", "exposicao"])

    def test_retrieve_hsts(self):
        chunks = knowledge.retrieve("o que e HSTS e como configurar", k=3)
        self.assertTrue(chunks)
        joined = " ".join(chunk.title + " " + chunk.text for chunk in chunks).lower()
        self.assertIn("hsts", joined)

    def test_retrieve_hardening(self):
        chunks = knowledge.retrieve("como proteger ssh no termux", k=3)
        self.assertTrue(any("ssh" in chunk.text.lower() for chunk in chunks))

    def test_empty_query(self):
        self.assertEqual(knowledge.retrieve(""), [])


if __name__ == "__main__":
    unittest.main()
