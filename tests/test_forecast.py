from gctip.forecast import poisson_forecast
from gctip.normalize import fingerprint,infer_category

def test_zero_data_forecast_is_finite():
 r=poisson_forecast([0]*30)
 assert r['expected_count']>=0 and r['lower_95']<=r['upper_95']

def test_fingerprint_removes_tracking_query():
 assert fingerprint('a','https://example.com/path?utm_source=x')==fingerprint('b','https://example.com/path')

def test_ransomware_category():
 assert infer_category('New ransomware campaign')=='ransomware'
