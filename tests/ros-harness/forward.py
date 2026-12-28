"""Test use: a TCP port that leads to one machine on a userspace tailnet, by
one `tailscale nc` per connection. Pausing or stopping the container it runs
in interrupts the path without touching either machine."""
import asyncio
import sys

SOCK, HOST, PORT = sys.argv[1:4]


async def pump(r, w):
    try:
        while b := await r.read(65536):
            w.write(b)
            await w.drain()
    except OSError:
        pass
    finally:
        try:
            w.close()
        except OSError:
            pass


async def serve(r, w):
    p = await asyncio.create_subprocess_exec("tailscale", f"--socket={SOCK}", "nc", HOST, PORT,
                                             stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
    await asyncio.wait([asyncio.create_task(pump(r, p.stdin)), asyncio.create_task(pump(p.stdout, w))],
                       return_when=asyncio.FIRST_COMPLETED)
    if p.returncode is None:
        p.kill()
    await p.wait()


async def main():
    async with await asyncio.start_server(serve, "0.0.0.0", 22) as s:
        await s.serve_forever()

asyncio.run(main())
