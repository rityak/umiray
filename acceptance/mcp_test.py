# /// script
# requires-python = ">=3.11"
# dependencies = ["mcp==1.30.0"]
# ///
"""T-010. Настоящий клиент MCP SDK для временной службы в каталоге labcli на ВМ."""
import argparse
import asyncio
import json
import re
import subprocess
import uuid
from datetime import timedelta

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.shared.exceptions import McpError

parser = argparse.ArgumentParser()
parser.add_argument("vm", choices=["umiray-debian", "umiray-win11"])
parser.add_argument("--stdio", action="store_true")
mode = parser.add_mutually_exclusive_group()
mode.add_argument("--short-https", action="store_true", help="Проверить откат на ответе Cloudflare длиной 16 КиБ")
mode.add_argument("--verify-https", action="store_true", help="Проверить передачу по внешнему HTTPS через ядро")
args = parser.parse_args()
prefix = "" if args.vm == "umiray-win11" else "./"
ssh = ["ssh", "-T", "-o", "LogLevel=ERROR", args.vm]
secret = str(uuid.uuid4())


def command(name):
    return [*ssh, f"cd labcli && {prefix}{name}"]


async def run(lab):
    directory = lab.stdout.readline().strip()
    assert re.fullmatch(r"lab-[A-Za-z0-9_-]+", directory), "lab startup"
    endpoint = f"--socket {directory}/ipc"

    def control(text):
        print(text, file=lab.stdin, flush=True)
        return lab.stdout.readline().strip()

    def cli(cmd, disabled=False):
        result = subprocess.run(command(f"umiray {cmd} {endpoint}"), input=b"",
                                capture_output=True, timeout=30)
        if disabled:
            assert result.returncode == 2 and b"mcp_disabled" in result.stderr
            return
        assert result.returncode == 0, cmd
        assert secret.encode() not in result.stdout, "CLI secret"
        return json.loads(result.stdout)

    cli("mcp", disabled=True)
    assert control("on") == "true"
    adapter = command(f"umiray mcp {endpoint}" + (" --stdio" if args.stdio else ""))
    params = StdioServerParameters(command=adapter[0], args=adapter[1:])
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=30)) as session:
            init = await session.initialize()
            await session.send_ping()
            tools = {t.name for t in (await session.list_tools()).tools}
            print(args.vm, init.serverInfo.name, init.protocolVersion, len(tools), flush=True)

            async def tool(name, error=None, **kw):
                result = await session.call_tool("umiray_" + name, kw)
                raw = result.content[0].text
                assert secret not in raw, name
                data = json.loads(raw)
                print(name, data.get("status"), data.get("code", ""), flush=True)
                assert result.isError == bool(error), name
                if error:
                    assert data["code"] == error
                return data

            for name, invalid in (("route_preview", {"engine": "unknown"}),
                                  ("diagnostics_query", {"limit": "invalid"})):
                try:
                    await tool(name, **invalid)
                except McpError as exc:
                    assert exc.error.code == -32602
                else:
                    raise AssertionError(name)
            status = (await tool("status"))["snapshot"]
            assert status == cli("status --json")
            payload = dict(expected_revision=status["revision"], source_id="lab",
                           source_name="lab", request_id="import-once",
                           raw_payload=f"vless://{secret}@edge.invalid:443?type=tcp#TCP\n"
                                       f"vless://{secret}@other.invalid:443?type=xhttp#XHTTP")
            imported = await tool("subscription_import", **payload)
            assert imported["added"] == 2
            assert (await tool("subscription_import", **payload))["idempotent_replay"]
            nodes = await tool("nodes_list")
            assert nodes == cli("nodes --json") and len(nodes["nodes"]) == 2
            for engine in ("mihomo", "sing-box"):
                analysis = await tool("engine_analyze", target_engine=engine)
                assert analysis == cli(f"engines analyze {engine} --json")
                report = analysis["report"]
                assert len(report["compatible_node_ids"]) == 1
                assert [n["display_name"] for n in report["incompatible_nodes"]] == ["XHTTP"]
                print(engine, "compatible", len(report["compatible_node_ids"]),
                      "excluded", len(report["incompatible_nodes"]), flush=True)
                preview = await tool("route_preview", engine=engine)
                assert preview == cli(f"preview --engine {engine} --json")
            settings = await tool("settings_get")
            assert settings == cli("settings --json")
            assert {"umiray_manual_get", "umiray_manual_patch"} <= tools
            for engine in ("miray", "sing-box", "mihomo"):
                manual = await tool("manual_get", engine=engine)
                config = manual["config"]
                assert not config["overrides"] and config["base"] == config["effective"]
                assert config["base"].keys() <= config["allowed"].keys()
            changes = {"/tcp-concurrent": not config["base"].get("/tcp-concurrent", False)}
            await tool("manual_patch", engine="mihomo", expected_revision=manual["revision"],
                       changes=changes, error="manual_verification_required")
            vpn = settings["bundle"]["vpn"]
            await tool("vpn_settings_update", error="mcp_setting_forbidden",
                       settings={**vpn, "allow_lan": not vpn["allow_lan"]},
                       expected_revision=settings["revision"])
            revision = settings["revision"]
            node = nodes["nodes"][0]["id"]
            await tool("apply_smart_ru", error="revision_conflict",
                       expected_revision=revision - 1, node_id=node)
            await tool("apply_smart_ru", error="invalid_route_target",
                       expected_revision=revision, node_id="missing")
            tcp = next(n for n in nodes["nodes"] if n["display_name"] == "TCP")
            changed = await tool("apply_smart_ru", expected_revision=revision, node_id=tcp["id"])
            assert changed["snapshot"]["active_target"]["node_id"] == tcp["id"]
            assert (await tool("route_presets"))["active_preset_id"] == "preset-smart-ru"
            preview = (await tool("route_preview", engine="mihomo"))["redacted_preview"]
            assert all(rule in preview for rule in (
                "DOMAIN-SUFFIX,ru,DIRECT", "DOMAIN-SUFFIX,xn--p1ai,DIRECT",
                "RULE-SET,rs_geoip_ru,DIRECT", "MATCH,TCP"))
            assert control("direct") == "true"
            assert (await tool("status"))["snapshot"]["active_target"] == {"kind": "direct"}
            assert cli("connect --no-tun --json")["status"] == "connected"
            assert (await tool("status"))["snapshot"]["connection"]["state"] == "connected"
            assert control("probe") == "65536"
            if args.short_https:
                before = (await tool("status"))["snapshot"]
                failed = await session.call_tool("umiray_vpn_settings_update", {
                    "expected_revision": before["revision"],
                    "settings": {**vpn, "sniffer_enabled": not vpn["sniffer_enabled"]},
                    "verify_tunnel": True,
                })
                assert failed.isError
                rollback = json.loads(failed.content[0].text)
                assert rollback["status"] == "change-rolled-back"
                assert rollback["probe"]["transferred_bytes"] == 16384
                after = (await tool("status"))["snapshot"]
                assert after["revision"] == before["revision"]
                assert after["connection"]["config_sha256"] == before["connection"]["config_sha256"]
                assert after["connection"]["pid"] != before["connection"]["pid"]
                assert control("probe") == "65536"
                failed = await session.call_tool("umiray_manual_patch", {
                    "engine": "mihomo", "expected_revision": after["revision"], "changes": changes})
                rollback = json.loads(failed.content[0].text)
                assert failed.isError and rollback["status"] == "change-rolled-back"
                assert rollback["probe"]["transferred_bytes"] == 16384
                manual = await tool("manual_get", engine="mihomo")
                assert manual["revision"] == before["revision"] and not manual["config"]["overrides"]
                assert control("probe") == "65536"
                print("HTTPS rollback 16384 -> 65536", flush=True)
            await tool("disconnect")
            connected = await tool("connect", enable_tun=False, verify_tunnel=args.verify_https)
            if args.verify_https:
                assert connected["probe"]["transferred_bytes"] >= 32768
                before = connected["snapshot"]
                updated = await tool("vpn_settings_update", expected_revision=before["revision"],
                                     settings={**vpn, "sniffer_enabled": not vpn["sniffer_enabled"]},
                                     verify_tunnel=True)
                assert updated["probe"]["transferred_bytes"] >= 32768
                assert updated["snapshot"]["connection"]["pid"] != before["connection"]["pid"]
                manual = await tool("manual_get", engine="mihomo")
                await tool("manual_patch", engine="mihomo", expected_revision=manual["revision"],
                           changes={"/mixed-port": 1234}, error="invalid_manual_config")
                applied = await tool("manual_patch", engine="mihomo", expected_revision=manual["revision"],
                                     changes=changes)
                assert applied["probe"]["transferred_bytes"] >= 32768
                current = await tool("manual_get", engine="mihomo")
                assert current["config"]["overrides"] == changes
                assert current["config"]["effective"]["/tcp-concurrent"] == changes["/tcp-concurrent"]
                assert current["config"]["base"] == manual["config"]["base"]
                reset = await tool("manual_patch", engine="mihomo", expected_revision=current["revision"],
                                   changes={"/tcp-concurrent": None})
                assert reset["probe"]["transferred_bytes"] >= 32768
                assert not (await tool("manual_get", engine="mihomo"))["config"]["overrides"]
                print("HTTPS verified", updated["probe"]["transferred_bytes"], flush=True)
            assert control("probe") == "65536"
            assert cli("disconnect --json")["status"] == "disconnected"
            assert len((await tool("diagnostics_query", limit=1))["page"]["events"]) == 1
            assert len(cli("diagnostics --limit 1 --json")["page"]["events"]) == 1
            assert control("off") == "true"
            await tool("status", error="mcp_disabled")
            cli("mcp --stdio", disabled=True)
            print("PASS", args.vm, "2 x 65536", flush=True)


launch = command("mcp_lab")
if args.short_https:
    url = "https://speed.cloudflare.com/__down?bytes=16384"
    launch[-1] = (f"cd labcli && UMIRAY_PROBE_URL='{url}' ./mcp_lab" if prefix else
                  f'cd labcli && set "UMIRAY_PROBE_URL={url}" && mcp_lab')

with subprocess.Popen(launch, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                      text=True) as fixture:
    try:
        asyncio.run(run(fixture))
    finally:
        fixture.stdin.close()
