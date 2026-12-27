# -----------------------------------------------------------------------------
# Copyright (C) 2026 The python-ndn authors
#
# This file is part of python-ndn.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
# -----------------------------------------------------------------------------
import asyncio as aio
import socket
import struct

from ..encoding import LpTypeNumber, TypeNumber, parse_tl_num
from .face import Face


_ETHERTYPE_NDN = 0x8624
_MAC_LEN = 6
_HEADER = struct.Struct(f'!{_MAC_LEN}s{_MAC_LEN}sH')
_MIN_FRAME_SIZE = 60
_MAX_NDN_PACKET_SIZE = 8800
_RECV_BUFFER_SIZE = _HEADER.size + _MAX_NDN_PACKET_SIZE


class EthernetFace(Face):

    def __init__(self, interface: str, remote_mac: str):
        super().__init__()
        self.interface = interface
        self.remote_mac_bytes = bytes.fromhex(remote_mac.replace(':', ''))
        if len(self.remote_mac_bytes) != _MAC_LEN:
            raise ValueError(f'Invalid Ethernet address: {remote_mac}')

    async def open(self):
        if self.running:
            raise RuntimeError('EthernetFace is already open')
        loop = aio.get_running_loop()
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        try:
            sock.bind((self.interface, _ETHERTYPE_NDN))
            _, _, _, _, local = sock.getsockname()
            if len(local) != _MAC_LEN:
                raise ValueError(f'Expected a {_MAC_LEN}-byte MAC on {self.interface}')
            self.tx_header = _HEADER.pack(self.remote_mac_bytes, local, _ETHERTYPE_NDN)
            self.rx_header = _HEADER.pack(local, self.remote_mac_bytes, _ETHERTYPE_NDN)
            sock.setblocking(False)
            self.close = loop.create_future()
            loop.add_reader(sock, self._receive)
        except Exception:
            sock.close()
            raise
        self.sock = sock
        self.running = True

    def send(self, data: bytes):
        if not self.running:
            raise RuntimeError('EthernetFace is closed')
        frame = self.tx_header + data
        self.sock.send(frame.ljust(_MIN_FRAME_SIZE, b'\0'))

    def _receive(self):
        try:
            frame = self.sock.recv(_RECV_BUFFER_SIZE)
        except BlockingIOError:
            return
        except OSError as exc:
            if not self.close.done():
                self.close.set_exception(exc)
            self.shutdown()
            return
        if not frame.startswith(self.rx_header):
            return

        offset = _HEADER.size
        try:
            typ, typ_len = parse_tl_num(frame, offset)
            siz, siz_len = parse_tl_num(frame, offset + typ_len)
        except (IndexError, struct.error):
            return
        end = offset + typ_len + siz_len + siz
        if typ in (TypeNumber.INTEREST, TypeNumber.DATA, LpTypeNumber.LP_PACKET) and end <= len(frame):
            aio.create_task(self.callback(typ, frame[offset:end]))

    async def run(self):
        try:
            await self.close
        finally:
            if self.close.cancelled():
                self.shutdown()

    def shutdown(self):
        if self.running:
            self.running = False
            self.close.get_loop().remove_reader(self.sock)
            self.sock.close()
            self.sock = None
            if not self.close.done():
                self.close.set_result(None)

    def isLocalFace(self):
        return False
