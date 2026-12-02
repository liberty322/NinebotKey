package com.ninebot.key.crypto

import com.ninebot.key.model.AdvInfo
import com.ninebot.key.protocol.Assembler
import com.ninebot.key.protocol.Frame
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test

class V2CryptoTest {

    @Test
    fun precommRoundTripMatches() {
        val client = V2Crypto()
        val server = V2Crypto()

        val key1 = "波音747".toByteArray(Charsets.UTF_8)
        client.setKey(key1, null)
        server.setKey(key1, null)

        val req = Frame(src = 0x3E, dst = 0x04, cmd = 0x5B).encode()
        val wire = client.encrypt(req)
        val decReq = Frame.decode(server.decrypt(wire))
        assertEquals(0x5B, decReq.cmd)
        assertEquals(0x3E, decReq.src)
        assertEquals(0x04, decReq.dst)

        val authParam = ByteArray(16) { (it + 1).toByte() }
        val sn = "N9TEST123456".toByteArray(Charsets.UTF_8)
        val resp = Frame(src = 0x04, dst = 0x3E, cmd = 0x5B, payload = authParam + sn).encode()
        val wireResp = server.encrypt(resp)
        val decResp = Frame.decode(client.decrypt(wireResp))
        assertArrayEquals(authParam + sn, decResp.payload)
    }

    @Test
    fun serialCtrAndTagRoundTrip() {
        val client = V2Crypto()
        val server = V2Crypto()
        val pwd = Hex.data("00112233445566778899aabbccddeeff")!!
        val auth = Hex.data("11223344556677889900aabbccddeeff")!!

        client.setAuth(auth)
        server.setAuth(auth)
        client.setKey(pwd, auth)
        server.setKey(pwd, auth)
        client.startSerial()
        server.startSerial()

        val f1 = Frame(src = 0x3E, dst = 0x04, cmd = 0x5D, payload = "SN123456".toByteArray()).encode()
        val w1 = client.encrypt(f1)
        val d1 = server.decrypt(w1)
        assertArrayEquals(f1, d1)

        val f2 = Frame(src = 0x04, dst = 0x3E, cmd = 0x5D, idx = 1).encode()
        val w2 = server.encrypt(f2)
        val d2 = client.decrypt(w2)
        assertArrayEquals(f2, d2)
    }

    @Test
    fun assemblerReassemblesFragmentedNotify() {
        val client = V2Crypto()
        val plain = Frame(src = 0x04, dst = 0x3E, cmd = 0x5B, payload = ByteArray(28) { it.toByte() }).encode()
        val wire = client.encrypt(plain)

        val asm = Assembler()
        val part1 = wire.copyOfRange(0, 15)
        val part2 = wire.copyOfRange(15, wire.size)
        assertEquals(0, asm.feed(part1).size)
        val out = asm.feed(part2)
        assertEquals(1, out.size)
        assertArrayEquals(wire, out[0])
    }

    @Test
    fun advInfoFromScanRecordParsesLittleEndianMfrId() {
        // 厂商字节 0x4E, 0x42 在 Android ScanRecord 中会被解析成小端 int 0x424E
        val payload = byteArrayOf(0x01, 0x02, 0x00, 0x10, 0x00)
        val info = AdvInfo.fromScanRecord(0x424E, payload, -65)
        assertNotNull(info)
        assertEquals(0x4E42, info!!.manufacturer)
        assertEquals(2, info.version)
        assertEquals(0x0110, info.model)
    }
}
