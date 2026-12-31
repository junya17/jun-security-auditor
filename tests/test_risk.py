import importlib.util
import os
import unittest
from datetime import datetime, timezone, timedelta
from unittest.mock import patch
from jun_security_auditor.risk import base_score, parse_catalog, fetch_catalog, risk_analysis
from jun_security_auditor.advisory import parse_detail

PYPI_IDENTITY = ("pypi","example","1.0")
J = ("npm","example","1.0")
CVE = "CVE-2099-12345"
GHSA = "GHSA-example"
V3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"


class RiskTests(unittest.TestCase):
    def test_real_calculator(self):
        if importlib.util.find_spec("cvss") is None:
            self.assertFalse(os.environ.get("GITHUB_ACTIONS"), "CI must install cvss")
            self.skipTest("cvss library unavailable in local execution environment")
        self.assertEqual(base_score("CVSS_V3", V3), 9.8)
        self.assertEqual(base_score("CVSS_V4", V4), 10.0)
        self.assertEqual(base_score("CVSS_V2", "AV:N/AC:L/Au:N/C:C/I:C/A:C"), 10.0)
        self.assertEqual(base_score("CVSS_V3", V3+"/E:U"), 9.8)
        self.assertIsNone(base_score("CVSS_V3", V3+"/AV:L"))
        self.assertIsNone(base_score("CVSS_V4", "CVSS:4.0/AV:N"))

    def test_invalid_score(self):
        self.assertIsNone(base_score("CVSS_V3","not-a-vector"))
        self.assertIsNone(base_score("CVSS_V5",V4))

    @patch("jun_security_auditor.risk.base_score",return_value=9.8)
    @patch("jun_security_auditor.risk.fetch_catalog")
    def test_alias_group_and_kev_priority(self, catalog, score):
        catalog.return_value=({CVE},{"status":"retrieved","date":"2099-01-01"})
        detail=parse_detail(GHSA,{"id":GHSA,"aliases":[CVE],"severity":[{"type":"CVSS_V3","score":V3}]},{PYPI_IDENTITY,J})
        groups, info=risk_analysis({GHSA:{PYPI_IDENTITY,J},CVE:{PYPI_IDENTITY}},[detail],True)
        self.assertEqual(info["matched_package_advisory_pairs"],3)
        self.assertEqual(info["total_groups"],2)
        self.assertTrue(all(g["priority"]=="P1" for g in groups))
        self.assertEqual(next(g for g in groups if g["ecosystem"]=="pypi")["advisory_ids"],[CVE,GHSA])

    @patch("jun_security_auditor.risk.base_score",return_value=None)
    def test_unknown_score_and_no_unsafe_dedup(self, score):
        detail=parse_detail(GHSA,{"id":GHSA,"related":[CVE]},{PYPI_IDENTITY})
        groups,info=risk_analysis({GHSA:{PYPI_IDENTITY},CVE:{PYPI_IDENTITY}},[detail])
        self.assertEqual(info["total_groups"],2)
        self.assertTrue(all(g["priority"]=="REVIEW" and g["provisional"] for g in groups))

    @patch("jun_security_auditor.risk.base_score",return_value=9.8)
    def test_package_specific_severity_not_borrowed(self, score):
        d=parse_detail(GHSA,{"id":GHSA,"affected":[
            {"package":{"ecosystem":"PyPI","name":"example"},"severity":[{"type":"CVSS_V3","score":V3}]}
        ]},{PYPI_IDENTITY,J})
        groups,_=risk_analysis({GHSA:{PYPI_IDENTITY,J}},[d])
        self.assertEqual(next(g for g in groups if g["ecosystem"]=="pypi")["priority"],"P2")
        self.assertEqual(next(g for g in groups if g["ecosystem"]=="npm")["priority"],"REVIEW")

    def test_catalog_freshness_and_duplicate(self):
        now=datetime.now(timezone.utc)
        data={"dateReleased":now.isoformat(),"count":1,"vulnerabilities":[{"cveID":CVE}]}
        self.assertEqual(parse_catalog(data,now)[0],{CVE})
        with self.assertRaises(ValueError):
            parse_catalog({**data,"dateReleased":(now-timedelta(days=8)).isoformat()},now)
        with self.assertRaises(ValueError):
            parse_catalog({**data,"count":2,"vulnerabilities":data["vulnerabilities"]*2},now)

    @patch("jun_security_auditor.risk.fetch_catalog")
    def test_catalog_only_with_consent_and_match(self,catalog):
        risk_analysis({GHSA:{PYPI_IDENTITY}},[],False)
        risk_analysis({},[],True)
        catalog.assert_not_called()
        catalog.return_value=(set(),{"status":"unverified"})
        rows, summary=risk_analysis({GHSA:{PYPI_IDENTITY}},[],True)
        self.assertEqual(rows[0]["kev_status"],"unverified")
        self.assertEqual(summary["kev"]["status"],"unverified")

    @patch("jun_security_auditor.risk.http.client.HTTPSConnection")
    def test_fixed_catalog_endpoints_and_redirect_rejected(self, conn):
        conn.return_value.getresponse.return_value.status=302
        ids, info=fetch_catalog()
        self.assertEqual(info["status"],"unverified")
        self.assertEqual(ids,set())
        self.assertEqual([c.args[0] for c in conn.call_args_list],["www.cisa.gov","raw.githubusercontent.com"])
