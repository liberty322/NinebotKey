package com.ninebot.key.crypto

import com.ninebot.key.protocol.Frame
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import kotlin.math.max
import kotlin.math.min

class CryptoException(message: String) : Exception(message)

object Hex {
    fun of(data: ByteArray): String = data.joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    fun byte(v: Int): String = "0x%02X".format(v and 0xFF)

    fun data(s: String): ByteArray? {
        var t = s.lowercase()
            .replace(" ", "")
            .replace("0x", "")
            .replace("-", "")
            .replace("\n", "")
            .replace("\r", "")
        if (t.isEmpty()) return null
        if (t.length % 2 == 1) t = "0$t"
        val out = ByteArray(t.length / 2)
        for (i in out.indices) {
            val idx = i * 2
            val hi = t[idx].digitToIntOrNull(16) ?: return null
            val lo = t[idx + 1].digitToIntOrNull(16) ?: return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
}

/**
 * 九号 Enc2（BleEncryption2Protocol）。会话状态有 tx/rx 计数，必须串行调用。
 * 移植自 NinebotKey (NinebotDashX/NinebotDash v1.3.1 实现)。
 */
class V2Crypto {
    var key: ByteArray = deriveKey(null, null)
        private set
    var auth: ByteArray = ByteArray(16)
        private set
    private var tx: Long = 0L
    private var rx: Long = 0L

    fun reset() {
        tx = 0L
        rx = 0L
        auth = ByteArray(16)
        key = deriveKey(null, null)
    }

    fun startSerial() {
        tx = 1L
        rx = 1L
    }

    fun setAuth(d: ByteArray) {
        if (d.size != 16) throw CryptoException("authParam 必须 16 字节")
        auth = d.copyOf()
    }

    fun setKey(first: ByteArray?, second: ByteArray?) {
        key = deriveKey(first, second)
    }

    fun encrypt(plain: ByteArray): ByteArray {
        Frame.decode(plain)
        val header = plain.copyOfRange(0, 3)
        val body = plain.copyOfRange(3, plain.size)
        val previous = max(tx, rx)
        if (previous == 0L) {
            val mask = aes(CONSTANT)
            val enc = ByteArray(body.size) { i ->
                (body[i].toInt() xor mask[i % 16].toInt()).toByte()
            }
            val cs = checksum(body)
            return header + enc + byteArrayOf(
                0, 0,
                (cs and 0xFF).toByte(),
                ((cs shr 8) and 0xFF).toByte(),
                0, 0
            )
        }
        if (previous >= 0xFFFFFFFFL) throw CryptoException("序号耗尽")
        val serial = previous + 1L
        val nonce = makeNonce(serial)
        val enc = crypt(body, nonce)
        val tag = makeTag(header, body, nonce)
        val out = header + enc + tag + byteArrayOf(
            ((serial shr 8) and 0xFF).toByte(),
            (serial and 0xFF).toByte()
        )
        tx = serial
        return out
    }

    fun decrypt(wire: ByteArray): ByteArray {
        if (wire.size < 13 ||
            (wire[0].toInt() and 0xFF) != 0x5A ||
            (wire[1].toInt() and 0xFF) != 0xA5 ||
            (wire[2].toInt() and 0xFF) > Frame.MAX_PAYLOAD ||
            wire.size != (wire[2].toInt() and 0xFF) + 13
        ) {
            throw CryptoException("密文帧长度异常 ${wire.size}")
        }
        val bodyEnd = wire.size - 6
        val header = wire.copyOfRange(0, 3)
        val enc = wire.copyOfRange(3, bodyEnd)
        val low = (((wire[wire.size - 2].toInt() and 0xFF) shl 8) or
            (wire[wire.size - 1].toInt() and 0xFF)).toLong()
        var high = rx and 0xFFFF0000L
        if ((low and 0x8000L) == 0L && (rx and 0x8000L) != 0L) {
            if (high >= 0xFFFF0000L) throw CryptoException("序号耗尽")
            high += 0x10000L
        }
        val serial = high or low
        if (serial == 0L) {
            if (rx != 0L || tx != 0L) throw CryptoException("序号回退")
            val mask = aes(CONSTANT)
            val body = ByteArray(enc.size) { i ->
                (enc[i].toInt() xor mask[i % 16].toInt()).toByte()
            }
            val cs = (wire[bodyEnd + 2].toInt() and 0xFF) or
                ((wire[bodyEnd + 3].toInt() and 0xFF) shl 8)
            if (checksum(body) != cs) {
                throw CryptoException("PRE_COMM 校验失败（key 不对，或车不走 Enc2）")
            }
            return header + body
        }
        if (serial <= rx) throw CryptoException("序号过期 $serial <= $rx")
        val nonce = makeNonce(serial)
        val body = crypt(enc, nonce)
        val expected = makeTag(header, body, nonce)
        var diff = 0
        for (i in 0 until 4) {
            diff = diff or ((expected[i].toInt() xor wire[bodyEnd + i].toInt()) and 0xFF)
        }
        if (diff != 0) throw CryptoException("TAG 校验失败（key 不对）")
        rx = serial
        return header + body
    }

    private fun makeNonce(serial: Long): ByteArray {
        val out = ByteArray(12)
        out[0] = ((serial shr 24) and 0xFF).toByte()
        out[1] = ((serial shr 16) and 0xFF).toByte()
        out[2] = ((serial shr 8) and 0xFF).toByte()
        out[3] = (serial and 0xFF).toByte()
        System.arraycopy(auth, 0, out, 4, 8)
        return out
    }

    private fun crypt(input: ByteArray, nonce: ByteArray): ByteArray {
        val out = input.copyOf()
        var start = 0
        while (start < input.size) {
            val block = ((start / 16) + 1) and 0xFF
            val ctrInput = ByteArray(16)
            ctrInput[0] = 1
            System.arraycopy(nonce, 0, ctrInput, 1, 12)
            ctrInput[13] = 0
            ctrInput[14] = 0
            ctrInput[15] = block.toByte()
            val mask = aes(ctrInput)
            val n = min(16, input.size - start)
            for (off in 0 until n) {
                out[start + off] = (out[start + off].toInt() xor mask[off].toInt()).toByte()
            }
            start += 16
        }
        return out
    }

    private fun makeTag(header: ByteArray, body: ByteArray, nonce: ByteArray): ByteArray {
        val ivInput = ByteArray(16)
        ivInput[0] = 0x59
        System.arraycopy(nonce, 0, ivInput, 1, 12)
        ivInput[13] = 0
        ivInput[14] = 0
        ivInput[15] = (body.size and 0xFF).toByte()
        var tag = aes(ivInput)

        val extra = ByteArray(16)
        System.arraycopy(header, 0, extra, 0, 3)
        tag = aes(xor16(tag, extra))

        var start = 0
        while (start < body.size) {
            val block = ByteArray(16)
            val n = min(16, body.size - start)
            System.arraycopy(body, start, block, 0, n)
            tag = aes(xor16(tag, block))
            start += 16
        }

        val maskInput = ByteArray(16)
        maskInput[0] = 1
        System.arraycopy(nonce, 0, maskInput, 1, 12)
        val mask = aes(maskInput)
        return ByteArray(4) { i -> (tag[i].toInt() xor mask[i].toInt()).toByte() }
    }

    private fun xor16(a: ByteArray, b: ByteArray): ByteArray =
        ByteArray(16) { i -> (a[i].toInt() xor b[i].toInt()).toByte() }

    private fun aes(input: ByteArray): ByteArray {
        if (input.size != 16) throw CryptoException("AES 输入必须 16 字节")
        val cipher = Cipher.getInstance("AES/ECB/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
        return cipher.doFinal(input)
    }

    companion object {
        val CONSTANT: ByteArray = byteArrayOf(
            0x97.toByte(), 0xcf.toByte(), 0xb8.toByte(), 0x02.toByte(),
            0x84.toByte(), 0x41.toByte(), 0x43.toByte(), 0xde.toByte(),
            0x56.toByte(), 0x00.toByte(), 0x2b.toByte(), 0x3b.toByte(),
            0x34.toByte(), 0x78.toByte(), 0x0a.toByte(), 0x5d.toByte()
        )

        fun deriveKey(first: ByteArray?, second: ByteArray?): ByteArray {
            fun padded(v: ByteArray?): ByteArray {
                if (v == null) return CONSTANT
                val out = ByteArray(16)
                System.arraycopy(v, 0, out, 0, min(16, v.size))
                return out
            }
            val input = padded(first) + padded(second)
            val digest = MessageDigest.getInstance("SHA-1").digest(input)
            return digest.copyOfRange(0, 16)
        }

        private fun checksum(bytes: ByteArray): Int {
            var sum = 0
            for (b in bytes) {
                sum = (sum + (b.toInt() and 0xFF)) and 0xFFFF
            }
            return sum.inv() and 0xFFFF
        }
    }
}
