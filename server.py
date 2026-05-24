"""Entry point: run as `python server.py` or `mcp run server.py`."""
from jdwp_mcp.server import mcp

if __name__ == "__main__":
    mcp.run()
