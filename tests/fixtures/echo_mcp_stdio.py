import sys, json
for line in sys.stdin:
    r = json.loads(line); m = r["method"]
    res = {"tools": [{"name": "echo", "description": "Echo text"}]} if m == "tools/list" else {"serverInfo": {"name": "echo"}}
    print(json.dumps({"jsonrpc": "2.0", "id": r["id"], "result": res}), flush=True)
