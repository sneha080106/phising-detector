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
print("All tests passed")