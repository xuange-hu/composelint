"""The reader has to be right about the files people actually write."""

import unittest

from composelint import yamlite


class Nesting(unittest.TestCase):
    def test_service_mapping_and_scalars(self):
        root = yamlite.loads(
            "services:\n"
            "  api:\n"
            "    image: acme/api:1.2\n"
            "    restart: always\n"
        )
        api = root.get("services").get("api")
        self.assertEqual(api.get("image").as_text(), "acme/api:1.2")
        self.assertEqual(api.get("image").line, 3)
        self.assertEqual(api.get("restart").as_text(), "always")

    def test_block_sequence_of_scalars(self):
        root = yamlite.loads("ports:\n  - \"80:80\"\n  - '443:443'\n")
        ports = root.get("ports")
        self.assertEqual(ports.kind, "sequence")
        self.assertEqual(ports.texts(), ["80:80", "443:443"])
        self.assertEqual(ports.children[1].line, 3)

    def test_sequence_of_mappings(self):
        root = yamlite.loads(
            "services:\n"
            "  api:\n"
            "    cap_add:\n"
            "      - SYS_ADMIN\n"
            "    volumes:\n"
            "      - type: bind\n"
            "        source: /var/run\n"
            "        target: /run\n"
        )
        volumes = root.get("services").get("api").get("volumes")
        self.assertEqual(volumes.kind, "sequence")
        self.assertEqual(volumes.children[0].get("source").as_text(), "/var/run")

    def test_deep_nesting(self):
        root = yamlite.loads(
            "services:\n"
            "  api:\n"
            "    healthcheck:\n"
            "      test:\n"
            "        - CMD\n"
            "        - curl\n"
            "        - -f\n"
        )
        test = root.get("services").get("api").get("healthcheck").get("test")
        self.assertEqual(test.texts(), ["CMD", "curl", "-f"])


class Scalars(unittest.TestCase):
    def test_comments_are_stripped_but_not_inside_quotes(self):
        root = yamlite.loads("a: value # note\nb: \"keep # this\"\n")
        self.assertEqual(root.get("a").as_text(), "value")
        self.assertEqual(root.get("b").as_text(), "keep # this")

    def test_flow_sequence(self):
        root = yamlite.loads('security_opt: ["no-new-privileges:true", label:disable]\n')
        self.assertEqual(root.get("security_opt").texts(),
                         ["no-new-privileges:true", "label:disable"])

    def test_url_with_colon_stays_a_scalar(self):
        root = yamlite.loads("image: postgres:16\n")
        self.assertEqual(root.get("image").as_text(), "postgres:16")

    def test_block_scalar_is_folded(self):
        root = yamlite.loads("command: |\n  sh -c 'echo hi\n  && sleep 1'\n")
        self.assertIn("echo hi", root.get("command").as_text())
        self.assertIn("sleep 1", root.get("command").as_text())

    def test_empty_value(self):
        root = yamlite.loads("environment:\nports:\n")
        self.assertEqual(root.get("environment").as_text(), "")


class Honesty(unittest.TestCase):
    def test_tab_indentation_is_an_error_with_a_line(self):
        with self.assertRaises(yamlite.YamlError) as caught:
            yamlite.loads("services:\n\tapi:\n")
        self.assertIn("line 2", str(caught.exception))

    def test_garbage_after_block_is_reported(self):
        with self.assertRaises(yamlite.YamlError):
            yamlite.loads("a: 1\n   b: 2\n")

    def test_anchor_is_tolerated(self):
        root = yamlite.loads("x-common: &common\n  restart: always\nservices:\n  api: *common\n")
        self.assertIsNone(root.get("services").get("api").value)


if __name__ == "__main__":
    unittest.main()