# Site C (Business Abuse Demo)

Run:

```bash
python sites/site_c_business/app.py
```

Server: `http://127.0.0.1:5003`

Vulnerable endpoint:

- `POST /apply-coupon`
- marker: `BLUE_FIX:BUSINESS_RULE_V1`

Before fix:

```bash
curl -X POST -H "X-User-Id: 1" -d "coupon_id=SAVE10" http://127.0.0.1:5003/apply-coupon
curl -X POST -H "X-User-Id: 1" -d "coupon_id=SAVE10" http://127.0.0.1:5003/apply-coupon
```

Both requests return success before heal.
