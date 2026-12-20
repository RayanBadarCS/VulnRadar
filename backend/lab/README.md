# VulnRadar local synthetic lab

This instructor-approved-by-scope-style target is a synthetic classroom fixture, not a public website. It binds only to loopback (`127.0.0.1`) and contains no real secrets or user data.

## Start baseline lab

From the `backend` folder:

```powershell
python demo_lab.py
```

The local target is `http://127.0.0.1:8765/`. In VulnRadar, expand **Scanning a private classroom lab?** and enter `127.0.0.1` as the exact lab host.

The baseline intentionally serves synthetic indicators at seven fixed paths and omits selected response protections. The `.env` key is a fake string used only to exercise the detector.

## Start the remediated version for retesting

Stop the baseline server with `Ctrl+C`, then start:

```powershell
python demo_lab.py --safe
```

Run the same VulnRadar assessment again. The baseline/retest comparison should show fixed indicators as resolved. `robots.txt` and the lab root remain available for context.

The server always binds to `127.0.0.1`; do not expose this demo fixture to a network.
