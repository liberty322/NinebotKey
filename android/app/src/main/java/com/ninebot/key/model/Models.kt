package com.ninebot.key.model

import android.bluetooth.BluetoothDevice
import com.ninebot.key.crypto.Hex
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * 九号车辆广播解析（厂商 ID 0x4E42 / 0x4E43 / 0x1F0F）
 */
data class AdvInfo(
    val manufacturer: Int,
    val version: Int,
    val model: Int?,
    val serial: ByteArray?,
    val rssi: Int,
    val raw: ByteArray
) {
    val versionLabel: String get() = "v$version"
    val isV3: Boolean get() = version == 3

    val summary: String
        get() {
            val parts = mutableListOf(versionLabel)
            model?.let { parts.add("model=$it") }
            serial?.let { parts.add("advSN=${it.size}B") }
            parts.add("${rssi}dBm")
            return parts.joinToString(" · ")
        }

    companion object {
        private val VALID_MFRS = setOf(0x4E42, 0x4E43, 0x1F0F)

        /**
         * 从 Android ScanRecord 的 manufacturerId (小端) + data 还原与 iOS 一致的原始字节并解析。
         */
        fun fromScanRecord(manufacturerId: Int, data: ByteArray, rssi: Int): AdvInfo? {
            val b0 = (manufacturerId and 0xFF).toByte()
            val b1 = ((manufacturerId shr 8) and 0xFF).toByte()
            val raw = ByteArray(2 + data.size)
            raw[0] = b0
            raw[1] = b1
            System.arraycopy(data, 0, raw, 2, data.size)
            return parse(raw, rssi)
        }

        fun parse(raw: ByteArray, rssi: Int): AdvInfo? {
            if (raw.size < 4) return null
            val mfr = ((raw[0].toInt() and 0xFF) shl 8) or (raw[1].toInt() and 0xFF)
            if (mfr !in VALID_MFRS) return null
            val payload = raw.copyOfRange(2, raw.size - 1)
            var version = 0
            var model: Int? = null
            var serial: ByteArray? = null

            when (mfr) {
                0x4E42 -> {
                    if (payload.size < 2) return null
                    version = payload[1].toInt() and 0xFF
                    val kind = payload[0].toInt() and 0xFF
                    if (kind in 1..15) {
                        if (payload.size >= 4) {
                            model = (kind shl 8) or (payload[3].toInt() and 0xFF)
                        }
                    } else {
                        model = kind
                    }
                }
                0x4E43 -> {
                    if (payload.size < 3) return null
                    model = ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)
                    version = payload[2].toInt() and 0xFF
                }
                else -> {
                    if (payload.isEmpty()) return null
                    version = payload[0].toInt() and 0x0F
                    var pos = 1
                    while (pos < payload.size) {
                        val marker = payload[pos].toInt() and 0xFF
                        pos++
                        val type = marker shr 5
                        val len = marker and 31
                        if (pos + len > payload.size) break
                        val value = payload.copyOfRange(pos, pos + len)
                        pos += len
                        if (type == 0 && len == 2) {
                            model = ((value[0].toInt() and 0xFF) shl 8) or (value[1].toInt() and 0xFF)
                        } else if (type in 1..3 && len > 0) {
                            serial = value
                        }
                    }
                }
            }
            return AdvInfo(
                manufacturer = mfr,
                version = version,
                model = model,
                serial = serial,
                rssi = rssi,
                raw = raw
            )
        }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is AdvInfo) return false
        return manufacturer == other.manufacturer &&
            version == other.version &&
            model == other.model &&
            rssi == other.rssi &&
            raw.contentEquals(other.raw)
    }

    override fun hashCode(): Int = raw.contentHashCode()
}

/**
 * 扫描到的一台设备
 */
data class Discovered(
    val id: String,
    val device: BluetoothDevice,
    val name: String,
    val adv: AdvInfo?,
    val rssi: Int
)

/**
 * 最终凭证
 */
data class Credential(
    val sn: String,
    val pwd: String,
    val ident: String?,
    val btName: String,
    val authParam: String,
    val advVersion: Int?,
    val model: Int?,
    val createdAt: Date
) {
    val json: String
        get() {
            val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
            val obj = JSONObject()
            obj.put("adv_version", advVersion ?: -1)
            obj.put("auth_param", authParam)
            obj.put("bt_name", btName)
            obj.put("created_at", fmt.format(createdAt))
            obj.put("ident", ident ?: "")
            obj.put("model", model ?: -1)
            obj.put("pwd", pwd)
            obj.put("sn", sn)
            obj.put("tool", "NinebotKey")
            return obj.toString(2)
        }
}
