"""Run with: python test_detector.py (after train.py)"""
from app import app
from predict import check

for u in ["https://github.com/login", "https://accounts.google.com/signin", "google.com"]:
    assert check(u)["verdict"] == "Known site", u

# Look-alikes must never be trusted
for u in ["http://github.com.evil.tk/login", "http://github.com@evil.tk/login",
          "http://evil.tk\\@github.com", "http://evil.tk/github.com",
          "https://sites.google.com/view/fake-login", "http://g00gle.com/signin"]:
    assert check(u)["verdict"] != "Known site", u

# Odd input must not crash
for u in ["http://[bad", "a", "http://", "?", "x" * 2000]:
    check(u)

client = app.test_client()
page = client.post("/", data={"url": "http://192.168.10.5/bank/login.php"}).get_data(as_text=True)
assert "Likely phishing" in page
page = client.post("/", data={"url": "<script>alert(1)</script>"}).get_data(as_text=True)
assert "<script>alert(1)" not in page
# highlighted pieces must rebuild the link, and page input stays escaped
r = check("http://paypal.com.verify-account.example.com/signin")
assert "".join(t for t, _ in r["parts"]) == "paypal.com.verify-account.example.com/signin"
assert any(flag for _, flag in r["parts"])
assert check("https://github.com/login")["parts"] == []
page = client.post("/", data={"url": "http://192.168.10.5/<img src=x>/login"}).get_data(as_text=True)
assert "<img src=x>" not in page
# message scanner
from scanner import find_links

sms = ("Dear user, your KYC expired. Update at http://sbi-kyc-update.example.com/login. "
       "Or visit www.bbc.com/news, bit.ly/abc123 (help@sbi.co.in). Hello.How are you? "
       "See file.txt, e.g. this one.")
assert find_links(sms) == ["http://sbi-kyc-update.example.com/login",
                           "www.bbc.com/news", "bit.ly/abc123"], find_links(sms)
assert find_links("http://github.com@evil.tk/x") == ["http://github.com@evil.tk/x"]
assert find_links("no links here") == []
page = client.post("/message", data={"message": sms}).get_data(as_text=True)
assert "3 link(s) checked" in page
page = client.post("/message", data={"message": "</textarea><script>x</script>"}).get_data(as_text=True)
assert "<script>x" not in page and "No links found" in page
assert client.get("/message").status_code == 200
print("All tests passed")