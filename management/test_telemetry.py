import json
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from .telemetry import PROM, SELECT, matrix


class LocalQuery(unittest.TestCase):
    @patch("management.telemetry.http.client.HTTPConnection")
    def test_fixed_prometheus_target_and_bounded_samples(self, conn):
        http = conn.return_value
        response = http.getresponse.return_value
        response.status = 200
        response.read.return_value = json.dumps({"status":"success","data":{"resultType":"matrix","result":[
            {"metric":{},"values":[[300,"0"],[900,"4.2"],[1200,"NaN"],[1501,"10"]]}
        ]}}).encode()
        query = PROM["LAN receive"]
        self.assertEqual(matrix("prom",query,3600), {"":{300:0.0,900:4.2}})
        conn.assert_called_once_with("127.0.0.1",9090,timeout=2.5)
        method, request = http.request.call_args.args
        self.assertEqual((method,urlsplit(request).path),("GET","/api/v1/query_range"))
        self.assertEqual(parse_qs(urlsplit(request).query)["query"],[query])
        response.status = 302
        self.assertIsNone(matrix("prom",query,3600))

    @patch("management.telemetry.http.client.HTTPConnection")
    def test_loki_allowlisted_aggregate_streams_only(self, conn):
        http = conn.return_value
        response = http.getresponse.return_value
        response.status = 200
        response.read.return_value = json.dumps({"status":"success","data":{"resultType":"matrix","result":[
            {"metric":{"job":"opnsense","app":"filterlog"},"values":[[3600,"4"]]},
            {"metric":{"job":"unexpected"},"values":[[3600,"25"]]},
        ]}}).encode()
        self.assertEqual(matrix("loki",SELECT[0],3600),{"opnsense/filterlog":{3600:4.0}})
        conn.assert_called_once_with("127.0.0.1",3100,timeout=2.5)
        _, request = http.request.call_args.args
        self.assertEqual(urlsplit(request).path,"/loki/api/v1/query_range")
        self.assertEqual(parse_qs(urlsplit(request).query)["end"],["3600000000000"])
