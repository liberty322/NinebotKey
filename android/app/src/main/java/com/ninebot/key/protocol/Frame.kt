package com.ninebot.key.protocol

import com.ninebot.key.crypto.CryptoException
import com.ninebot.key.crypto.Hex

/**
 * 明文帧: 5A A5 LEN SRC DST CMD IDX PAYLOAD
 */
data class Frame(
    val src: Int,
    val dst: Int,
    val cmd: Int,
    val idx: Int = 0,
    val payload: ByteArray = ByteArray(0)
) {
    fun encode(): ByteArray {
        val out = ByteArray(7 + payload.size)
        out[0] = 0x5A.toByte()
        out[1] = 0xA5.toByte()
        out[2] = (payload.size and 0xFF).toByte()
        out[3] = (src and 0xFF).toByte()
        out[4] = (dst and 0xFF).toByte()
        out[5] = (cmd and 0xFF).toByte()
        out[6] = (idx and 0xFF).toByte()
        System.arraycopy(payload, 0, out, 7, payload.size)
        return out
    }

    val hex: String get() = Hex.of(payload)

    val label: String
        get() = "src=${Hex.byte(src)} dst=${Hex.byte(dst)} cmd=${Hex.byte(cmd)} idx=${Hex.byte(idx)} len=${payload.size}"

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Frame) return false
        return src == other.src && dst == other.dst && cmd == other.cmd &&
            idx == other.idx && payload.contentEquals(other.payload)
    }

    override fun hashCode(): Int {
        var r = src
        r = 31 * r + dst
        r = 31 * r + cmd
        r = 31 * r + idx
        r = 31 * r + payload.contentHashCode()
        return r
    }

    companion object {
        const val MAX_PAYLOAD = 242

        fun decode(data: ByteArray): Frame {
            if (data.size < 7 ||
                (data[0].toInt() and 0xFF) != 0x5A ||
                (data[1].toInt() and 0xFF) != 0xA5 ||
                (data[2].toInt() and 0xFF) > MAX_PAYLOAD ||
                data.size != (data[2].toInt() and 0xFF) + 7
            ) {
                throw CryptoException("帧格式错误 len=${data.size}")
            }
            return Frame(
                src = data[3].toInt() and 0xFF,
                dst = data[4].toInt() and 0xFF,
                cmd = data[5].toInt() and 0xFF,
                idx = data[6].toInt() and 0xFF,
                payload = data.copyOfRange(7, data.size)
            )
        }
    }
}

/**
 * 把 GATT 通知碎片拼回整帧。加密态每帧总长为 LEN + 13。
 */
class Assembler(private val trailer: Int = 13) {
    private val buf = ArrayList<Byte>(256)

    @Synchronized
    fun reset() {
        buf.clear()
    }

    @Synchronized
    fun feed(data: ByteArray): List<ByteArray> {
        val out = ArrayList<ByteArray>()
        for (byte in data) {
            if (buf.size > 1024) buf.removeAt(0)
            buf.add(byte)
            while (true) {
                if (buf.isEmpty()) break
                if ((buf[0].toInt() and 0xFF) != 0x5A) {
                    buf.removeAt(0)
                    continue
                }
                if (buf.size < 2) break
                if ((buf[1].toInt() and 0xFF) != 0xA5) {
                    buf.removeAt(0)
                    continue
                }
                if (buf.size < 3) break
                val len = buf[2].toInt() and 0xFF
                if (len > Frame.MAX_PAYLOAD) {
                    buf.removeAt(0)
                    continue
                }
                val total = len + trailer
                if (buf.size < total) break
                val frame = ByteArray(total) { buf[it] }
                out.add(frame)
                repeat(total) { buf.removeAt(0) }
            }
        }
        return out
    }
}
