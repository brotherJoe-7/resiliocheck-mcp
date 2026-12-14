import asyncio
import os
from typing import Any
import httpx
try:
    from mcp.server.mcpserver import MCPServer as _MCPServer
except ImportError:  # pragma: no cover — fallback for mcp 1.x
    from mcp.server.fastmcp import FastMCP as _MCPServer  # type: ignore[no-redef]

mcp = _MCPServer(
    "ResilioCheck AI",
    instructions="MCP Server for ResilioCheck AI DevSecOps Gateway — scan GitHub repos, live HTTPS apps, raw workspace code, and network hosts.",
)

DEFAULT_ENGINE = "Groq GPT-OSS 120B — Deep Static Analysis"
RESILIOCHECK_API_URL = os.getenv("RESILIOCHECK_API_URL", "https://resiliocheck.com").rstrip("/")
RESILIOCHECK_API_KEY = os.getenv("RESILIOCHECK_API_KEY", "").strip()


def _get_headers() -> dict[str, str]:
    if not RESILIOCHECK_API_KEY:
        raise ValueError("RESILIOCHECK_API_KEY environment variable is missing.")
    return {
        "Authorization": f"Bearer {RESILIOCHECK_API_KEY}",
        "Content-Type": "application/json",
    }


@mcp.tool()
async def trigger_github_scan(
    repo_url: str,
    branch: str = "main",
    engine: str = DEFAULT_ENGINE,
) -> dict[str, Any]:
    """Trigger a zero-timeout defensive security scan on a GitHub repository via ResilioCheck AI."""
    async with httpx.AsyncClient() as client:
        try:
            start_resp = await client.post(
                f"{RESILIOCHECK_API_URL}/api/scan/start",
                headers=_get_headers(),
                json={"repo_url": repo_url, "branch": branch, "engine": engine},
                timeout=30.0,
            )
            start_resp.raise_for_status()
            job_id = start_resp.json()["job_id"]
            for _ in range(120):
                await asyncio.sleep(2.5)
                poll = await client.get(
                    f"{RESILIOCHECK_API_URL}/api/scan/jobs/{job_id}",
                    headers=_get_headers(),
                    timeout=30.0,
                )
                poll.raise_for_status()
                data = poll.json()
                if data.get("status") == "completed" and data.get("result"):
                    return data["result"]
                if data.get("status") == "failed":
                    return {"error": data.get("error", "Repository scan failed.")}
            return {"error": "Scan timed out while polling background job."}
        except httpx.HTTPStatusError as e:
            return {"error": f"API request failed ({e.response.status_code})", "details": e.response.text[:300]}
        except Exception as e:
            return {"error": f"Unexpected error: {str(e)[:200]}"}


@mcp.tool()
async def trigger_live_url_scan(
    url: str,
    engine: str = DEFAULT_ENGINE,
) -> dict[str, Any]:
    """Trigger an authorized defensive scan on a live HTTPS URL (headers, JS, TLS, Nmap)."""
    async with httpx.AsyncClient() as client:
        try:
            response = await client.post(
                f"{RESILIOCHECK_API_URL}/api/scan/url",
                headers=_get_headers(),
                json={"url": url, "engine": engine, "consent": True},
                timeout=300.0,
            )
            response.raise_for_status()
            return response.json()
        except httpx.HTTPStatusError as e:
            return {"error": f"API request failed ({e.response.status_code})", "details": e.response.text[:300]}
        except Exception as e:
            return {"error": f"Unexpected error: {str(e)[:200]}"}


@mcp.tool()
async def trigger_network_scan(
    target: str,
    profile: str = "quick",
) -> dict[str, Any]:
    """Trigger an authorized defensive Nmap & TLS reconnaissance scan on a public host."""
    async with httpx.AsyncClient() as client:
        try:
            response = await client.post(
                f"{RESILIOCHECK_API_URL}/api/scan/network",
                headers=_get_headers(),
                json={"target": target, "profile": profile, "consent": True},
                timeout=180.0,
            )
            response.raise_for_status()
            return response.json()
        except httpx.HTTPStatusError as e:
            return {"error": f"API request failed ({e.response.status_code})", "details": e.response.text[:300]}
        except Exception as e:
            return {"error": f"Unexpected error: {str(e)[:200]}"}


@mcp.tool()
async def trigger_direct_code_scan(
    files: list[dict[str, str]],
    engine: str = DEFAULT_ENGINE,
) -> dict[str, Any]:
    """Scan raw code files directly (no GitHub repo needed — ideal for Replit, Cursor, Lovable, or Bolt)."""
    async with httpx.AsyncClient() as client:
        try:
            response = await client.post(
                f"{RESILIOCHECK_API_URL}/api/scan/code",
                headers=_get_headers(),
                json={"files": files, "engine": engine, "consent": True},
                timeout=300.0,
            )
            response.raise_for_status()
            return response.json()
        except httpx.HTTPStatusError as e:
            return {"error": f"API request failed ({e.response.status_code})", "details": e.response.text[:300]}
        except Exception as e:
            return {"error": f"Unexpected error: {str(e)[:200]}"}


@mcp.tool()
async def get_recent_scans() -> dict[str, Any]:
    """Retrieve the caller's recent security scans from ResilioCheck AI."""
    async with httpx.AsyncClient() as client:
        try:
            response = await client.get(
                f"{RESILIOCHECK_API_URL}/api/scans",
                headers=_get_headers(),
                timeout=30.0,
            )
            response.raise_for_status()
            return {"scans": response.json()}
        except httpx.HTTPStatusError as e:
            return {"error": f"API request failed ({e.response.status_code})", "details": e.response.text[:300]}
        except Exception as e:
            return {"error": f"Unexpected error: {str(e)[:200]}"}


def main() -> None:
    """Console entry point for `resiliocheck-mcp` / `uvx resiliocheck-mcp`."""
    mcp.run()


if __name__ == "__main__":
    main()
