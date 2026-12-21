import unittest

from modules.rdap_intelligence import _get_contacts, _contact_from_entity


def vcard(*properties):
    return ["vcard", [["version", {}, "text", "4.0"], *properties]]


def prop(name, value, params=None, value_type="text"):
    return [name, params or {}, value_type, value]


class RegistrationContactTests(unittest.TestCase):
    def setUp(self):
        self.entities = [
            {
                "handle": "2",
                "roles": ["registrar"],
                "vcardArray": vcard(prop("fn", "Example Registrar")),
                "entities": [
                    {
                        "roles": ["abuse"],
                        "vcardArray": vcard(
                            prop("fn", "Abuse Desk"),
                            prop("tel", "tel:+1.555.0100", {"type": ["voice"]}, "uri"),
                            prop("email", "abuse@example.test"),
                        ),
                    }
                ],
            },
            {
                "roles": ["registrant"],
                "vcardArray": vcard(
                    prop("fn", "Jane Example"),
                    prop("email", "registrant@example.test"),
                    prop("email", "billing@example.test"),
                    prop("tel", "+1.555.0101", {"type": ["voice"]}, "uri"),
                    prop("tel", "+1.555.0102", {"type": ["fax"]}, "uri"),
                    prop("adr", ["", "", "10 Example Road", "Exampletown", "ON", "A1A 1A1", "CA"]),
                ),
            },
            {
                "roles": ["technical"],
                "vcardArray": vcard(prop("fn", "John Smith"), prop("email", "john@example.test")),
            },
            {
                "roles": ["administrative"],
                "vcardArray": vcard(prop("fn", "Ronald Brown"), prop("email", "ronald@example.test")),
            },
            {
                "roles": ["technical"],
                "vcardArray": vcard(prop("fn", "Second Technical Contact"), prop("email", "second@example.test")),
            },
            {
                "vcardArray": vcard(prop("fn", "Unlabelled Contact"), prop("email", "unlabelled@example.test")),
            },
        ]

    def test_all_nested_and_unmatched_vcards_are_retained(self):
        contacts, other, all_contacts = _get_contacts(self.entities)
        self.assertEqual(contacts["registrar"]["name"], "Example Registrar")
        self.assertEqual(contacts["abuse"]["email"], "abuse@example.test")
        self.assertEqual(contacts["technical"]["name"], "John Smith")
        self.assertEqual(contacts["registrant"]["emails"], [
            "registrant@example.test", "billing@example.test"
        ])
        self.assertEqual(len(all_contacts), 7)
        names = [item["name"] for item in other]
        self.assertIn("Ronald Brown", names)
        self.assertIn("Second Technical Contact", names)
        self.assertIn("Unlabelled Contact", names)

    def test_phone_fax_and_address_are_preserved(self):
        contacts, _other, _all_contacts = _get_contacts(self.entities)
        registrant = contacts["registrant"]
        self.assertEqual(registrant["phone"], "+1.555.0101")
        self.assertEqual(registrant["fax"], "+1.555.0102")
        self.assertIn("10 Example Road", registrant["mailing_address"])
        self.assertEqual(contacts["abuse"]["phone"], "+1.555.0100")

    def test_every_contact_has_role_or_unspecified_label(self):
        _contacts, other, _all_contacts = _get_contacts(self.entities)
        unlabelled = next(item for item in other if item["name"] == "Unlabelled Contact")
        self.assertEqual(unlabelled["roles"], ["unspecified"])


if __name__ == "__main__":
    unittest.main()
