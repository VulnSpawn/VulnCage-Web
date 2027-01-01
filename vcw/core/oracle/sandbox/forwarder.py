import asyncio
import json
import os
import signal
import sys
import time

CHUNK = 65536
MAX_LINES = 100_000
LOOPBACK = ("127.0.0.1", "::1")


class Log:
    def __init__(self, path: str):
        self.f = open(path, "a", encoding="utf-8")
        self.lines = 0

    def connection(self, peer) -> None:
        if self.lines >= MAX_LINES or (peer and peer[0] in LOOPBACK):
            return
        try:
            self.f.write(json.dumps({"t": round(time.time(), 3), "peer": f"{peer[0]}:{peer[1]}" if peer else ""})
                         + "\n")
            self.f.flush()
        except OSError:
            os._exit(1)  # the log is part of the run's record: no silent gaps
        self.lines += 1


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(CHUNK)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except OSError:
        pass
    try:
        if writer.can_write_eof():
            writer.write_eof()
    except (OSError, RuntimeError):
        pass


async def _handle(client_r, client_w, host: str, port: int, log: Log) -> None:
    log.connection(client_w.get_extra_info("peername"))
    try:
        up_r, up_w = await asyncio.open_connection(host, port)
    except OSError:
        client_w.close()
        return
    try:
        await asyncio.gather(_pipe(client_r, up_w), _pipe(up_r, client_w))
    finally:
        for w in (up_w, client_w):
            w.close()


async def main(listen: int, host: str, port: int, log_path: str) -> None:
    log = Log(log_path)  # created before the port opens: the caller waits for both
    server = await asyncio.start_server(lambda r, w: _handle(r, w, host, port, log), "0.0.0.0", listen)
    stop = asyncio.Event()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop.set)
    await stop.wait()
    server.close()  # not `async with`: its exit waits for every open connection; asyncio.run cancels them


if __name__ == "__main__":
    asyncio.run(main(int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), sys.argv[4]))
