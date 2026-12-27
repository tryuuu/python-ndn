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
import asyncio
import socket
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, Mock, patch

import pytest

from ndn import encoding as enc
from ndn.client_conf import default_face, read_client_conf
from ndn.transport.ethernet_face import EthernetFace


LOCAL = bytes.fromhex('02 11 22 33 44 55')
REMOTE = bytes.fromhex('00 11 22 33 44 ab')
MAC = REMOTE.hex(':').upper()
ETHERTYPE = b'\x86\x24'
RX_HEADER = LOCAL + REMOTE + ETHERTYPE
TX_HEADER = REMOTE + LOCAL + ETHERTYPE
INTEREST = bytes(enc.make_interest('/test', enc.InterestParam()))
DATA = bytes(enc.make_data('/test', enc.MetaInfo(), b'x' * 300))
LP = bytes(enc.tlv_encode(enc.LpPacket(lp_packet=enc.LpPacketValue(fragment=INTEREST))))


@asynccontextmanager
async def open_face():
    if not hasattr(socket, 'AF_UNIX'):
        pytest.skip('Requires Unix datagram socket pairs')
    raw, peer = socket.socketpair(type=socket.SOCK_DGRAM)
    with raw, peer, patch('ndn.transport.ethernet_face.socket') as api:
        peer.setblocking(False)
        sock = api.socket.return_value = Mock(wraps=raw)
        sock.bind = Mock()
        sock.getsockname.return_value = ('eth0', 0x8624, 0, 1, LOCAL)
        face = EthernetFace('eth0', MAC)
        await face.open()
        try:
            yield face, peer
        finally:
            face.shutdown()


class TestEthernetFace:
    def test_config(self, monkeypatch):
        monkeypatch.setenv('NDN_CLIENT_TRANSPORT', f'ether://Eth0/{MAC}')
        face = default_face(read_client_conf()['transport'])
        assert isinstance(face, EthernetFace)
        assert face.interface == 'Eth0'
        assert face.remote_mac_bytes == REMOTE
        assert not face.isLocalFace()

    @pytest.mark.parametrize('mac', ['bad', '00:11:22:33:44', '00:11:22:33:44:55:66'])
    def test_invalid_peer(self, mac):
        with pytest.raises(ValueError):
            EthernetFace('eth0', mac)

    def test_send(self):
        async def exercise():
            async with open_face() as (face, peer):
                for packet in (INTEREST, DATA, LP):
                    face.send(memoryview(packet))
                    assert peer.recv(2048) == TX_HEADER + packet.ljust(46, b'\0')

        asyncio.run(exercise())

    def test_receive(self):
        async def exercise():
            received = asyncio.Queue()

            async def callback(typ, packet):
                received.put_nowait((typ, packet))

            async with open_face() as (face, peer):
                face.callback = callback
                for packet in (INTEREST, DATA, LP):
                    peer.send(RX_HEADER + packet.ljust(46, b'\0'))
                    assert await asyncio.wait_for(received.get(), 1) == (packet[0], packet)

        asyncio.run(exercise())

    @pytest.mark.parametrize('frame', [
        pytest.param(b'', id='empty'),
        pytest.param(LOCAL + LOCAL + ETHERTYPE + INTEREST, id='wrong-source'),
        pytest.param(REMOTE + REMOTE + ETHERTYPE + INTEREST, id='wrong-destination'),
        pytest.param(LOCAL + REMOTE + b'\x08\x00' + INTEREST, id='wrong-ethertype'),
        pytest.param(RX_HEADER + b'\x05\xfd', id='truncated-length'),
        pytest.param(RX_HEADER + DATA[:-1], id='truncated-value'),
        pytest.param(RX_HEADER + b'\x01\x00', id='unknown-type'),
    ])
    def test_invalid_frames(self, frame):
        async def exercise():
            async with open_face() as (face, peer):
                face.callback = AsyncMock()
                peer.send(frame)
                face._receive()
                face.callback.assert_not_called()

        asyncio.run(exercise())

    def test_open_shutdown(self):
        async def exercise():
            async with open_face() as (face, _):
                sock = face.sock
                sock.bind.assert_called_once_with(('eth0', 0x8624))
                task = asyncio.create_task(face.run())
                await asyncio.sleep(0)
                face.shutdown()
                await asyncio.wait_for(task, 1)
                assert not face.running
                sock.close.assert_called_once()
                with pytest.raises(RuntimeError):
                    face.send(INTEREST)

        asyncio.run(exercise())

    def test_reopen(self):
        async def exercise():
            face = EthernetFace('eth0', MAC)
            loop = asyncio.get_running_loop()
            with patch('ndn.transport.ethernet_face.socket') as api, \
                    patch.object(loop, 'add_reader'), patch.object(loop, 'remove_reader'):
                api.socket.return_value.getsockname.return_value = ('eth0', 0x8624, 0, 1, LOCAL)
                await face.open()
                task = asyncio.create_task(face.run())
                await asyncio.sleep(0)
                face.shutdown()
                await face.open()
                await task
                assert face.running
                face.shutdown()

        asyncio.run(exercise())

    def test_bind_failure(self):
        face = EthernetFace('eth0', MAC)
        with patch('ndn.transport.ethernet_face.socket') as api:
            sock = api.socket.return_value
            sock.bind.side_effect = OSError
            with pytest.raises(OSError):
                asyncio.run(face.open())
            api.socket.assert_called_once_with(api.AF_PACKET, api.SOCK_RAW)
            sock.close.assert_called_once()
            assert not face.running
