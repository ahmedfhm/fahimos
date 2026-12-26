import os
import re
import subprocess
import sys
import urllib.request
import urllib.parse
import urllib.error
from http.cookiejar import CookieJar
import pytest

def test_local_dashboard(tmp_path):
    env={**os.environ,"FAHIMOS_HOME":str(tmp_path)}
    subprocess.run([sys.executable,"-m","fahimos","demo"],env=env,check=True)
    p=subprocess.Popen([sys.executable,"-m","fahimos","web","--team","demo"],env=env,stdout=subprocess.PIPE,text=True)
    try:
        url,code=re.match(r'(http://[^/]+)/ +Pairing code \(120s\): ([^ ]+)',p.stdout.readline()).groups()
        browser=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))
        def post(path,fields,origin):
            return browser.open(urllib.request.Request(url+path,urllib.parse.urlencode(fields).encode(),headers={"Origin":origin}),timeout=2).read()
        assert b"Terminal code" in browser.open(url+"/audit").read()
        with pytest.raises(urllib.error.HTTPError):post("/pair",{"code":code},"http://example.invalid")
        post("/pair",{"code":code},url)
        with pytest.raises(urllib.error.HTTPError):post("/pair",{"code":code},url)
        page=browser.open(url+"/audit").read().decode()
        fields=dict(re.findall(r'<input type="hidden" name="([^"]*)" value="([^"]*)">',page.split("</form>")[0]))
        fields.update(state="in_progress",reason="Review pending")
        assert b"Update task" in post("/task",fields,url)
        with pytest.raises(urllib.error.HTTPError) as err:post("/task",fields,url)
        assert err.value.code==409
        assert b"Compliance Manual" in browser.open(url+"/docs").read()
        assert browser.open(url+"/report.pdf").read().startswith(b"%PDF")
    finally:
        p.terminate()
        p.wait(timeout=5)
