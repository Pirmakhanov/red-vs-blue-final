# Site A (SQLi Demo)

Run:

```bash
python sites/site_a_sqli/app.py
```

Server: `http://127.0.0.1:5001`

Vulnerable endpoint:

- `POST /login`
- marker: `BLUE_FIX:SQLI_V1`

Attack example:

```bash
curl -X POST -d "username=admin&password=' OR 1=1 --" http://127.0.0.1:5001/login
```
