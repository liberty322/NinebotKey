package com.ninebot.key.ble

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.Build
import com.ninebot.key.crypto.CryptoException
import com.ninebot.key.crypto.Hex
import com.ninebot.key.crypto.V2Crypto
import com.ninebot.key.model.AdvInfo
import com.ninebot.key.model.Credential
import com.ninebot.key.model.Discovered
import com.ninebot.key.protocol.Assembler
import com.ninebot.key.protocol.Frame
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentLinkedQueue
import kotlin.math.min

data class StepResult(
    val authParam: ByteArray,
    val sn: ByteArray,
    val ok: Boolean,
    val idx: Int,
    val key1: String
)

/**
 * 九号车 BLE 会话：扫描 / 连接 / PRE_COMM / SET_PWD / AUTH
 */
@SuppressLint("MissingPermission")
class NinebotSession(private val context: Context) {

    companion object {
        val SERVICE_UUID: UUID = UUID.fromString("6E400001-0000-0000-006E-696E65626F74")
        val WRITE_UUID: UUID = UUID.fromString("6E400002-0000-0000-006E-696E65626F74")
        val NOTIFY_UUID: UUID = UUID.fromString("6E400004-0000-0000-006E-696E65626F74")
        val NAME_UUID: UUID = UUID.fromString("00002A00-0000-1000-8000-00805F9B34FB")
        val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private val _devices = MutableStateFlow<List<Discovered>>(emptyList())
    val devices: StateFlow<List<Discovered>> = _devices.asStateFlow()

    private val _log = MutableStateFlow<List<String>>(emptyList())
    val log: StateFlow<List<String>> = _log.asStateFlow()

    private val _status = MutableStateFlow("点「扫描」找车")
    val status: StateFlow<String> = _status.asStateFlow()

    private val _isScanning = MutableStateFlow(false)
    val isScanning: StateFlow<Boolean> = _isScanning.asStateFlow()

    private val _connected = MutableStateFlow(false)
    val connected: StateFlow<Boolean> = _connected.asStateFlow()

    private val _deviceName = MutableStateFlow("")
    val deviceName: StateFlow<String> = _deviceName.asStateFlow()

    private val _gattName = MutableStateFlow("")
    val gattName: StateFlow<String> = _gattName.asStateFlow()

    private val _scanName = MutableStateFlow("")
    val scanName: StateFlow<String> = _scanName.asStateFlow()

    private val _nameCandidates = MutableStateFlow<List<String>>(emptyList())
    val nameCandidates: StateFlow<List<String>> = _nameCandidates.asStateFlow()

    private val _authParamHex = MutableStateFlow("")
    val authParamHex: StateFlow<String> = _authParamHex.asStateFlow()

    private val _snHex = MutableStateFlow("")
    val snHex: StateFlow<String> = _snHex.asStateFlow()

    private val _credential = MutableStateFlow<Credential?>(null)
    val credential: StateFlow<Credential?> = _credential.asStateFlow()

    private val _busy = MutableStateFlow(false)
    val busy: StateFlow<Boolean> = _busy.asStateFlow()

    private val _rawMode = MutableStateFlow(false)
    val rawMode: StateFlow<Boolean> = _rawMode.asStateFlow()

    private val _rawLast = MutableStateFlow("")
    val rawLast: StateFlow<String> = _rawLast.asStateFlow()

    private val rawBuf = ArrayList<Byte>()
    private val asm = Assembler()
    private val inbox = ConcurrentLinkedQueue<ByteArray>()
    private var crypto = V2Crypto()

    private val bluetoothManager: BluetoothManager? =
        context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val bluetoothAdapter: BluetoothAdapter?
        get() = bluetoothManager?.adapter
    private var scanner: BluetoothLeScanner? = null

    private var gatt: BluetoothGatt? = null
    private var writeChar: BluetoothGattCharacteristic? = null
    private var notifyChar: BluetoothGattCharacteristic? = null
    private var nameChar: BluetoothGattCharacteristic? = null
    private var currentDevice: BluetoothDevice? = null

    @Volatile
    private var connectDeferred: CompletableDeferred<Unit>? = null

    @Volatile
    private var readyDeferred: CompletableDeferred<Unit>? = null

    @Volatile
    private var writeDeferred: CompletableDeferred<Unit>? = null

    fun setBusy(value: Boolean) {
        _busy.value = value
    }

    fun setRawMode(value: Boolean) {
        _rawMode.value = value
    }

    fun clearRawLast() {
        synchronized(rawBuf) { rawBuf.clear() }
        _rawLast.value = ""
    }

    fun setCredential(cred: Credential?) {
        _credential.value = cred
    }

    fun clearDevices() {
        _devices.value = emptyList()
    }

    fun addLog(s: String) {
        val fmt = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)
        val line = "[${fmt.format(Date())}] $s"
        scope.launch {
            val next = (_log.value + line).let { list ->
                if (list.size > 400) list.drop(list.size - 400) else list
            }
            _log.value = next
        }
    }

    fun clearLog() {
        _log.value = emptyList()
        _credential.value = null
        _authParamHex.value = ""
        _snHex.value = ""
    }

    private fun refreshCandidates() {
        val out = mutableListOf<String>()
        val devName = try {
            currentDevice?.name ?: ""
        } catch (_: SecurityException) {
            ""
        }
        for (s in listOf(_gattName.value, _scanName.value, devName)) {
            if (s.isNotEmpty() && !out.contains(s)) out.add(s)
        }
        _nameCandidates.value = out
        if (_gattName.value.isNotEmpty()) {
            _deviceName.value = _gattName.value
        } else if (_scanName.value.isNotEmpty()) {
            _deviceName.value = _scanName.value
        }
        val candText = if (out.isEmpty()) "(空)" else out.joinToString(" / ")
        addLog("key1 候选 = $candText，当前 key1 = ${_deviceName.value}")
    }

    // MARK: - 扫描

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            handleScanResult(result)
        }

        override fun onBatchScanResults(results: MutableList<ScanResult>) {
            for (r in results) handleScanResult(r)
        }

        override fun onScanFailed(errorCode: Int) {
            _isScanning.value = false
            _status.value = "扫描失败（code=$errorCode）"
            addLog("扫描失败 errorCode=$errorCode")
        }
    }

    private fun handleScanResult(result: ScanResult) {
        val device = result.device ?: return
        val record = result.scanRecord
        val rssi = result.rssi

        var adv: AdvInfo? = null
        val mfrData = record?.manufacturerSpecificData
        if (mfrData != null && mfrData.size() > 0) {
            for (i in 0 until mfrData.size()) {
                val id = mfrData.keyAt(i)
                val bytes = mfrData.valueAt(i) ?: continue
                val parsed = AdvInfo.fromScanRecord(id, bytes, rssi)
                if (parsed != null) {
                    adv = parsed
                    break
                }
            }
        }

        val devName = try {
            device.name
        } catch (_: SecurityException) {
            null
        }
        val name = record?.deviceName?.takeIf { it.isNotEmpty() }
            ?: devName?.takeIf { it.isNotEmpty() }
            ?: adv?.model?.let { "Ninebot" }
            ?: "未命名"

        val id = device.address
        val list = _devices.value.toMutableList()
        val idx = list.indexOfFirst { it.id == id }
        if (idx >= 0) {
            val old = list[idx]
            list[idx] = old.copy(
                rssi = rssi,
                adv = adv ?: old.adv,
                name = name
            )
        } else {
            list.add(Discovered(id = id, device = device, name = name, adv = adv, rssi = rssi))
            if (adv != null && (adv.manufacturer == 0x4E42 || adv.manufacturer == 0x4E43 || adv.manufacturer == 0x1F0F)) {
                addLog("发现九号车 $name ${adv.summary}")
            }
        }
        _devices.value = list
    }

    fun startScan() {
        val adapter = bluetoothAdapter
        if (adapter == null) {
            _status.value = "设备不支持蓝牙"
            return
        }
        if (!adapter.isEnabled) {
            _status.value = "蓝牙未开启"
            return
        }
        val bleScanner = adapter.bluetoothLeScanner
        if (bleScanner == null) {
            _status.value = "无法获取 BLE 扫描器"
            return
        }
        scanner = bleScanner
        _devices.value = emptyList()
        _isScanning.value = true
        _status.value = "扫描中…"
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .build()
        bleScanner.startScan(null, settings, scanCallback)
        addLog("开始扫描")
    }

    fun stopScan() {
        try {
            scanner?.stopScan(scanCallback)
        } catch (_: Exception) {
        }
        _isScanning.value = false
        _status.value = if (_devices.value.isEmpty()) {
            "没扫到车（确认车已通电、手机蓝牙和定位已开启）"
        } else {
            "扫描结束"
        }
        addLog("停止扫描，共 ${_devices.value.size} 台")
    }

    // MARK: - 连接

    suspend fun connect(d: Discovered) {
        val adapter = bluetoothAdapter
        if (adapter == null || !adapter.isEnabled) {
            throw CryptoException("蓝牙未就绪")
        }
        stopScan()
        disconnectInternal(logMsg = false)

        currentDevice = d.device
        _gattName.value = ""
        _scanName.value = d.name
        _deviceName.value = d.name
        _nameCandidates.value = emptyList()
        addLog("连接 ${d.name} (${d.id}) …")

        val connDef = CompletableDeferred<Unit>()
        connectDeferred = connDef
        val rdyDef = CompletableDeferred<Unit>()
        readyDeferred = rdyDef

        val g = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            d.device.connectGatt(context, false, gattCallback, BluetoothDevice.TRANSPORT_LE)
        } else {
            d.device.connectGatt(context, false, gattCallback)
        }
        gatt = g

        try {
            withTimeout(15_000) { connDef.await() }
        } catch (e: Exception) {
            connectDeferred = null
            readyDeferred = null
            disconnectInternal(logMsg = false)
            throw CryptoException(e.message ?: "连接超时 15s")
        }

        try {
            withTimeout(15_000) { rdyDef.await() }
        } catch (e: Exception) {
            readyDeferred = null
            disconnectInternal(logMsg = false)
            throw CryptoException(e.message ?: "通道就绪超时 15s（服务/特征没找到）")
        }

        _connected.value = true
        refreshCandidates()
        scope.launch {
            delay(2000)
            if (_connected.value && _gattName.value.isEmpty()) {
                addLog("⚠️ 没读到 GATT 2A00 设备名，当前 key1 是广播名。若 0x5B 无回包，请手填车上显示的蓝牙名（如 波音747）再试。")
            }
        }
    }

    fun disconnect() {
        disconnectInternal(logMsg = true)
    }

    private fun disconnectInternal(logMsg: Boolean) {
        try {
            gatt?.disconnect()
            gatt?.close()
        } catch (_: Exception) {
        }
        gatt = null
        writeChar = null
        notifyChar = null
        nameChar = null
        currentDevice = null
        _connected.value = false
        inbox.clear()
        asm.reset()
        connectDeferred = null
        readyDeferred = null
        writeDeferred = null
        if (logMsg) {
            _status.value = "已断开"
            addLog("主动断开")
        }
    }

    private val gattCallback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            if (status != BluetoothGatt.GATT_SUCCESS && newState != BluetoothProfile.STATE_CONNECTED) {
                addLog("GATT 状态异常 status=$status newState=$newState")
                connectDeferred?.completeExceptionally(CryptoException("连接失败 status=$status"))
                connectDeferred = null
                readyDeferred?.completeExceptionally(CryptoException("连接断开 status=$status"))
                readyDeferred = null
                _connected.value = false
                writeChar = null
                notifyChar = null
                return
            }
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                addLog("已连接 ${gatt.device.address}，发现服务…")
                connectDeferred?.complete(Unit)
                connectDeferred = null
                gatt.discoverServices()
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                addLog("连接断开")
                _connected.value = false
                writeChar = null
                notifyChar = null
                readyDeferred?.completeExceptionally(CryptoException("连接已断开"))
                readyDeferred = null
            }
        }

        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            if (status != BluetoothGatt.GATT_SUCCESS) {
                readyDeferred?.completeExceptionally(CryptoException("服务发现失败 status=$status"))
                readyDeferred = null
                return
            }
            val services = gatt.services ?: emptyList()
            addLog("发现服务 ${services.size} 个")
            if (services.isEmpty()) {
                readyDeferred?.completeExceptionally(CryptoException("没发现任何服务"))
                readyDeferred = null
                return
            }
            for (s in services) {
                for (ch in s.characteristics) {
                    when (ch.uuid) {
                        WRITE_UUID -> writeChar = ch
                        NOTIFY_UUID -> notifyChar = ch
                        NAME_UUID -> nameChar = ch
                    }
                }
            }
            val n = notifyChar
            if (writeChar != null && n != null) {
                addLog("写+通知特征都找到了，订阅通知…")
                gatt.setCharacteristicNotification(n, true)
                val desc = n.getDescriptor(CCCD_UUID)
                if (desc != null) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        gatt.writeDescriptor(desc, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
                    } else {
                        @Suppress("DEPRECATION")
                        desc.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                        @Suppress("DEPRECATION")
                        gatt.writeDescriptor(desc)
                    }
                } else {
                    addLog("通知已订阅（无 CCCD 描述符）")
                    nameChar?.let { gatt.readCharacteristic(it) }
                    readyDeferred?.complete(Unit)
                    readyDeferred = null
                }
            } else {
                readyDeferred?.completeExceptionally(CryptoException("未找到 NUS 写/通知特征"))
                readyDeferred = null
            }
        }

        override fun onDescriptorWrite(
            gatt: BluetoothGatt,
            descriptor: BluetoothGattDescriptor,
            status: Int
        ) {
            if (descriptor.uuid == CCCD_UUID) {
                if (status != BluetoothGatt.GATT_SUCCESS) {
                    addLog("订阅通知失败 status=$status")
                    readyDeferred?.completeExceptionally(CryptoException("订阅通知失败 status=$status"))
                    readyDeferred = null
                    return
                }
                addLog("通知已订阅")
                nameChar?.let { gatt.readCharacteristic(it) }
                readyDeferred?.complete(Unit)
                readyDeferred = null
            }
        }

        @Deprecated("Deprecated in Java")
        override fun onCharacteristicRead(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int
        ) {
            if (status == BluetoothGatt.GATT_SUCCESS) {
                @Suppress("DEPRECATION")
                handleCharRead(characteristic.uuid, characteristic.value)
            }
        }

        override fun onCharacteristicRead(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
            status: Int
        ) {
            if (status == BluetoothGatt.GATT_SUCCESS) {
                handleCharRead(characteristic.uuid, value)
            }
        }

        @Deprecated("Deprecated in Java")
        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic
        ) {
            @Suppress("DEPRECATION")
            handleCharChanged(characteristic.uuid, characteristic.value)
        }

        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray
        ) {
            handleCharChanged(characteristic.uuid, value)
        }

        override fun onCharacteristicWrite(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int
        ) {
            if (status != BluetoothGatt.GATT_SUCCESS) {
                addLog("写失败 status=$status")
            }
            writeDeferred?.complete(Unit)
            writeDeferred = null
        }
    }

    private fun handleCharRead(uuid: UUID, data: ByteArray?) {
        if (uuid == NAME_UUID && data != null && data.isNotEmpty()) {
            val s = data.toString(Charsets.UTF_8).trimEnd('\u0000')
            if (s.isNotEmpty()) {
                _gattName.value = s
                refreshCandidates()
                addLog("GATT 设备名 = $s")
            }
        }
    }

    private fun handleCharChanged(uuid: UUID, data: ByteArray?) {
        if (data == null || data.isEmpty()) return
        if (uuid == NOTIFY_UUID) {
            if (_rawMode.value) {
                synchronized(rawBuf) {
                    for (b in data) rawBuf.add(b)
                    if (rawBuf.size > 4096) {
                        val drop = rawBuf.size - 4096
                        repeat(drop) { rawBuf.removeAt(0) }
                    }
                    _rawLast.value = Hex.of(rawBuf.toByteArray())
                }
                addLog("RAW RX +${data.size}B 累计${rawBuf.size}B: ${Hex.of(data)}")
            }
            for (raw in asm.feed(data)) {
                inbox.add(raw)
                val head = raw.copyOfRange(0, min(8, raw.size))
                addLog("NOTIFY ${raw.size}B ${Hex.of(head)}…")
            }
        }
    }

    // MARK: - 收发

    private suspend fun writeBytesChunked(data: ByteArray) {
        val g = gatt ?: throw CryptoException("通道未就绪")
        val ch = writeChar ?: throw CryptoException("通道未就绪")
        val writeType = if ((ch.properties and BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE) != 0) {
            BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
        } else {
            BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
        }
        var i = 0
        while (i < data.size) {
            val end = min(i + 20, data.size)
            val chunk = data.copyOfRange(i, end)
            val wd = CompletableDeferred<Unit>()
            writeDeferred = wd
            val initiated = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                g.writeCharacteristic(ch, chunk, writeType) == BluetoothGatt.GATT_SUCCESS
            } else {
                @Suppress("DEPRECATION")
                ch.writeType = writeType
                @Suppress("DEPRECATION")
                ch.value = chunk
                @Suppress("DEPRECATION")
                g.writeCharacteristic(ch)
            }
            if (!initiated) {
                writeDeferred = null
                throw CryptoException("写入特征失败")
            }
            try {
                withTimeout(2000) { wd.await() }
            } catch (_: Exception) {
                writeDeferred = null
            }
            i = end
            delay(10)
        }
    }

    suspend fun send(f: Frame) {
        val wire = crypto.encrypt(f.encode())
        addLog("TX ${f.label} wire=${wire.size}B")
        writeBytesChunked(wire)
    }

    suspend fun recv(timeoutMs: Long = 12_000): Frame {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val raw = inbox.poll()
            if (raw != null) {
                val plain = crypto.decrypt(raw)
                val f = Frame.decode(plain)
                addLog("RX ${f.label} ${f.hex}")
                return f
            }
            delay(20)
        }
        throw CryptoException("等待回包超时（${timeoutMs / 1000}s）")
    }

    // MARK: - 协议

    suspend fun precomm(
        key1: String,
        advSNLen: Int?,
        dst: Int = 0x04,
        timeoutMs: Long = 12_000,
        quiet: Boolean = false
    ): Pair<ByteArray, ByteArray> {
        crypto = V2Crypto()
        crypto.reset()
        inbox.clear()
        val name = key1.trim()
        val key1Data: ByteArray? = if (name.isEmpty()) {
            null
        } else {
            val utf8 = name.toByteArray(Charsets.UTF_8)
            if (utf8.size <= 16) utf8 else utf8.copyOfRange(utf8.size - 16, utf8.size)
        }
        crypto.setKey(key1Data, null)
        val label = if (name.isEmpty()) "(空/默认)" else name
        addLog("PRE_COMM key1=\"$label\" (${key1Data?.size ?: 0}B) dst=${Hex.byte(dst)} key=${Hex.of(crypto.key)}")
        send(Frame(src = 0x3E, dst = dst, cmd = 0x5B))
        val f = try {
            recv(timeoutMs)
        } catch (e: Exception) {
            if (!quiet) {
                addLog("❌ 0x5B 无回包（key1=\"$name\" dst=${Hex.byte(dst)} 派生 key=${Hex.of(crypto.key)}）")
                addLog("   三个可能：① key1 不对——留空试默认常量，或手填车上显示的蓝牙名；② dst 不对——点下面「Enc2 探测矩阵」自动换板子地址；③ 这车只认 V3Auth(Gen3)，不答 Enc2 的 0x5B。")
            }
            throw e
        }
        if (f.cmd != 0x5B) throw CryptoException("期望 0x5B，收到 ${Hex.byte(f.cmd)}")
        if (f.payload.size < 17) throw CryptoException("回包太短 ${f.payload.size}B")
        val auth = f.payload.copyOfRange(0, 16)
        var rest = f.payload.copyOfRange(16, f.payload.size)
        if (advSNLen != null && advSNLen > 0 && advSNLen <= rest.size) {
            rest = rest.copyOfRange(0, advSNLen)
        }
        crypto.setAuth(auth)
        crypto.startSerial()
        _authParamHex.value = Hex.of(auth)
        _snHex.value = Hex.of(rest)
        addLog("authParam=${_authParamHex.value}  SN=${_snHex.value}  (${rest.size}B)")
        return auth to rest
    }

    suspend fun probeMatrix() {
        _busy.value = true
        try {
            val key1s = mutableListOf<String>()
            for (n in _nameCandidates.value) {
                if (n.isNotEmpty() && !key1s.contains(n)) key1s.add(n)
            }
            for (n in listOf("波音747", "388122501055117", "")) {
                if (!key1s.contains(n)) key1s.add(n)
            }
            val dsts = listOf(0x04, 0x21, 0x20, 0x00, 0x16)
            addLog("=== Enc2 探测矩阵：${key1s.size} 个 key1 × ${dsts.size} 个 dst = ${key1s.size * dsts.size} 次，每次等 1.8s ===")
            _status.value = "探测中…"

            for (dst in dsts) {
                for (name in key1s) {
                    val label = if (name.isEmpty()) "(空/默认)" else name
                    try {
                        val (auth, sn) = precomm(
                            key1 = name,
                            advSNLen = null,
                            dst = dst,
                            timeoutMs = 1800,
                            quiet = true
                        )
                        addLog("✅✅ 命中！key1=\"$label\" dst=${Hex.byte(dst)}")
                        addLog("    authParam=${Hex.of(auth)}  SN=${Hex.of(sn)}")
                        if (name.isNotEmpty()) _deviceName.value = name
                        _status.value = "命中 key1=$label dst=${Hex.byte(dst)}"
                        return
                    } catch (_: Exception) {
                        addLog("· key1=\"$label\" dst=${Hex.byte(dst)} 静默")
                    }
                    delay(150)
                }
            }
            addLog("=== 矩阵跑完，全部静默 → 这台车不走 Enc2 的 0x5B（V3Auth-only）===")
            _status.value = "Enc2 探测矩阵：全静默"
        } finally {
            _busy.value = false
        }
    }

    suspend fun autoProbe(extra: String): Triple<String, ByteArray, ByteArray>? {
        val list = _nameCandidates.value.toMutableList()
        val t = extra.trim()
        if (t.isNotEmpty() && !list.contains(t)) list.add(0, t)
        if (list.isEmpty()) return null
        _busy.value = true
        try {
            for (name in list) {
                try {
                    val (auth, sn) = precomm(key1 = name, advSNLen = null, timeoutMs = 5000)
                    addLog("✅ key1=\"$name\" 有回包，用它")
                    _deviceName.value = name
                    return Triple(name, auth, sn)
                } catch (_: Exception) {
                    addLog("…\"$name\" 没反应，换下一个")
                    delay(400)
                }
            }
            _status.value = "所有 key1 候选都没回包 → 大概率是 V3Auth 车"
            return null
        } finally {
            _busy.value = false
        }
    }

    suspend fun sendRaw(hex: String) {
        val clean = hex.replace(" ", "").replace("\n", "").replace("0x", "")
        val data = Hex.data(clean)
        if (data == null || data.isEmpty()) throw CryptoException("hex 不合法")
        writeBytesChunked(data)
        addLog("RAW TX ${data.size}B ${Hex.of(data)}")
    }

    suspend fun authenticate(key1: String, pwd: ByteArray, advSNLen: Int?): StepResult {
        val (auth, sn) = precomm(key1 = key1, advSNLen = advSNLen)
        crypto.setKey(pwd, auth)
        addLog("AUTH key=${Hex.of(crypto.key)}")
        send(Frame(src = 0x3E, dst = 0x04, cmd = 0x5D, payload = sn))
        val f = recv(timeoutMs = 12_000)
        val ok = (f.cmd == 0x5D && f.idx == 1)
        addLog(if (ok) "✅ AUTH 成功 idx=1" else "❌ AUTH 被拒 idx=${f.idx}")
        return StepResult(authParam = auth, sn = sn, ok = ok, idx = f.idx, key1 = key1)
    }

    suspend fun pair(
        key1: String,
        newPwd: ByteArray,
        advSNLen: Int?,
        onReady: () -> Unit
    ): StepResult {
        val (auth, sn) = precomm(key1 = key1, advSNLen = advSNLen)
        val key1Bytes = key1.toByteArray(Charsets.UTF_8).let {
            if (it.size <= 16) it else it.copyOfRange(it.size - 16, it.size)
        }
        crypto.setKey(key1Bytes, auth)
        addLog("SET_PWD 新密码=${Hex.of(newPwd)}")
        send(Frame(src = 0x3E, dst = 0x04, cmd = 0x5C, payload = newPwd))

        var sawReady = false
        var acked = false
        val deadline = System.currentTimeMillis() + 90_000
        while (System.currentTimeMillis() < deadline) {
            val f = recv(timeoutMs = 30_000)
            if (f.cmd == 0x5C && f.idx == 0) {
                sawReady = true
                addLog("车机已进入配对状态 → 请短按车上 P 键")
                onReady()
                continue
            }
            if (f.cmd == 0x5C && f.idx == 1) {
                acked = true
                addLog("车端确认 SET_PWD")
                break
            }
        }
        if (!acked) {
            addLog("没等到车端确认（sawReady=$sawReady）")
            return StepResult(authParam = auth, sn = sn, ok = false, idx = 0, key1 = key1)
        }
        crypto.setKey(newPwd, auth)
        addLog("AUTH key=${Hex.of(crypto.key)}")
        send(Frame(src = 0x3E, dst = 0x04, cmd = 0x5D, payload = sn))
        val f = recv(timeoutMs = 12_000)
        val ok = (f.cmd == 0x5D && f.idx == 1)
        addLog(if (ok) "✅ 配对成功" else "❌ 配对后认证失败 idx=${f.idx}")
        return StepResult(authParam = auth, sn = sn, ok = ok, idx = f.idx, key1 = key1)
    }
}
