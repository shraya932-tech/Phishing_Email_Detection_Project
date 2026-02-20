import requests
import json
import time
url='http://127.0.0.1:5000/api/analyze-email'
for i in range(10):
    try:
        r=requests.post(url,json={'subject':'Test','from':'user@example.com','body':'Your PayPal account is suspended. Verify now!!! http://phish.example.com'}, timeout=5)
        print('STATUS',r.status_code)
        try:
            print(json.dumps(r.json(), indent=2))
        except Exception:
            print('No json response')
        break
    except Exception as e:
        time.sleep(0.5)
        if i==9:
            print('ERROR', e)
