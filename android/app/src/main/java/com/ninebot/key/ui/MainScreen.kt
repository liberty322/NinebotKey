package com.ninebot.key.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AutoFixHigh
import androidx.compose.material.icons.filled.Casino
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.GridView
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ninebot.key.ble.NinebotSession
import com.ninebot.key.crypto.Hex
import com.ninebot.key.model.Credential
import com.ninebot.key.model.Discovered
import kotlinx.coroutines.launch
import java.security.SecureRandom
import java.util.Date

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    session: NinebotSession,
    onRequestScan: () -> Unit,
    onRequestConnect: (Discovered) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val devices by session.devices.collectAsState()
    val log by session.log.collectAsState()
    val status by session.status.collectAsState()
    val isScanning by session.isScanning.collectAsState()
    val connected by session.connected.collectAsState()
    val deviceName by session.deviceName.collectAsState()
    val nameCandidates by session.nameCandidates.collectAsState()
    val authParamHex by session.authParamHex.collectAsState()
    val snHex by session.snHex.collectAsState()
    val credential by session.credential.collectAsState()
    val busy by session.busy.collectAsState()
    val rawMode by session.rawMode.collectAsState()
    val rawLast by session.rawLast.collectAsState()

    var nameOverride by remember { mutableStateOf("") }
    var pwdInput by remember { mutableStateOf("") }
    var identInput by remember { mutableStateOf("") }
    var rawHex by remember { mutableStateOf("") }
    var showLog by remember { mutableStateOf(false) }

    val key1 = nameOverride.trim().ifEmpty { deviceName }
    val pwdBytes = Hex.data(pwdInput)
    val pwdValid = pwdBytes != null && pwdBytes.size == 16

    fun toast(msg: String) {
        Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()
    }

    fun copyText(label: String, text: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        toast("已复制$label")
    }

    fun advSNLen(): Int? {
        return devices.firstOrNull { it.name == deviceName }?.adv?.serial?.size
    }

    fun randomPwdHex(): String {
        val bytes = ByteArray(16)
        SecureRandom().nextBytes(bytes)
        return Hex.of(bytes)
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("NinebotKey 取证", fontWeight = FontWeight.SemiBold) },
                actions = {
                    TextButton(onClick = {
                        if (isScanning) session.stopScan() else onRequestScan()
                    }) {
                        Text(if (isScanning) "停止" else "扫描", fontSize = 16.sp)
                    }
                }
            )
        }
    ) { innerPadding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 14.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item { Spacer(Modifier.height(4.dp)) }

            // ① 找车
            item {
                SectionCard(
                    title = "① 找车",
                    footer = "把车通电，点右上角「扫描」。列表里 v3 表示广播版本 v3（九号新车常见），v2 是老的 Enc2 车。"
                ) {
                    Text(
                        status,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (devices.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        devices.forEachIndexed { idx, d ->
                            if (idx > 0) HorizontalDivider(modifier = Modifier.padding(vertical = 6.dp))
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable(enabled = !busy) {
                                        onRequestConnect(d)
                                        if (nameOverride.isEmpty()) nameOverride = d.name
                                    }
                                    .padding(vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(d.name, style = MaterialTheme.typography.bodyLarge)
                                    Text(
                                        d.adv?.summary ?: "无九号厂商数据 · ${d.rssi}dBm · ${d.id}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                if (connected && deviceName == d.name) {
                                    Icon(
                                        Icons.Default.CheckCircle,
                                        contentDescription = "已连接",
                                        tint = Color(0xFF2E7D32)
                                    )
                                }
                            }
                        }
                        Spacer(Modifier.height(4.dp))
                        TextButton(
                            onClick = { session.clearDevices() },
                            colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)
                        ) {
                            Text("清空列表")
                        }
                    }
                }
            }

            // ② 认证参数
            if (connected || authParamHex.isNotEmpty()) {
                item {
                    SectionCard(
                        title = "② 认证参数（0x5B 回包）",
                        footer = "key1 = BLE 广播名按 UTF-8 取最后 16 字节。authParam = 0x5B 回包前 16 字节，SN = 其余字节（长度参考广播里的 advSN）。"
                    ) {
                        OutlinedTextField(
                            value = nameOverride,
                            onValueChange = { nameOverride = it },
                            label = { Text("设备名 key1") },
                            placeholder = { Text(deviceName.ifEmpty { "如 波音747" }) },
                            singleLine = true,
                            textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(Modifier.height(8.dp))
                        KeyValueRow("authParam", authParamHex.ifEmpty { "—" })
                        KeyValueRow("SN", snHex.ifEmpty { "—" })
                        Spacer(Modifier.height(6.dp))
                        OutlinedTextField(
                            value = identInput,
                            onValueChange = { identInput = it },
                            label = { Text("ident(可选)") },
                            placeholder = { Text("32 hex，仅记录用") },
                            singleLine = true,
                            textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(Modifier.height(10.dp))
                        Button(
                            onClick = {
                                scope.launch {
                                    session.setBusy(true)
                                    try {
                                        session.precomm(key1 = key1, advSNLen = advSNLen())
                                        toast("拿到认证参数")
                                    } catch (e: Exception) {
                                        toast("失败：${e.message}")
                                    } finally {
                                        session.setBusy(false)
                                    }
                                }
                            },
                            enabled = !busy && connected,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("读取认证参数（0x5B）")
                        }
                        Spacer(Modifier.height(6.dp))
                        OutlinedButton(
                            onClick = {
                                scope.launch {
                                    toast("逐个候选试 0x5B…")
                                    val r = session.autoProbe(nameOverride)
                                    if (r != null) {
                                        nameOverride = r.first
                                        toast("key1=\"${r.first}\" 有回包")
                                    } else {
                                        toast("全部候选都没回包 → 大概率 V3Auth 车")
                                    }
                                }
                            },
                            enabled = !busy && connected,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(Icons.Default.AutoFixHigh, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("自动试所有 key1 候选")
                        }
                        Spacer(Modifier.height(6.dp))
                        OutlinedButton(
                            onClick = { scope.launch { session.probeMatrix() } },
                            enabled = !busy && connected,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(Icons.Default.GridView, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Enc2 探测矩阵（key1 × dst 板地址）")
                        }
                        Spacer(Modifier.height(6.dp))
                        Text(
                            "矩阵会依次试 默认key1/车名/VIN × dst 0x04/0x21/0x20/0x00/0x16，约 40 秒。全静默即可认定这车不走 Enc2。",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (nameCandidates.isNotEmpty()) {
                            Spacer(Modifier.height(4.dp))
                            Text(
                                "候选：" + nameCandidates.joinToString(" / "),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }

            // ③ 验证 / 配对
            item {
                SectionCard(
                    title = "③ 验证 / 配对",
                    footer = "配对会用新密码覆盖车端保存的密码：九号出行会掉线，需要它自己重新配对才能恢复。确认要配对再点。"
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedTextField(
                            value = pwdInput,
                            onValueChange = { pwdInput = it },
                            label = { Text("密码（32 位 hex）") },
                            singleLine = true,
                            textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                            modifier = Modifier.weight(1f)
                        )
                        Spacer(Modifier.width(6.dp))
                        TextButton(onClick = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            val text = cm.primaryClip?.getItemAt(0)?.text?.toString()?.trim()
                            if (!text.isNullOrEmpty()) pwdInput = text
                        }) {
                            Text("粘贴")
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    Button(
                        onClick = {
                            val pwd = pwdBytes ?: return@Button
                            scope.launch {
                                session.setBusy(true)
                                try {
                                    val r = session.authenticate(key1 = key1, pwd = pwd, advSNLen = advSNLen())
                                    if (r.ok) {
                                        session.setCredential(
                                            Credential(
                                                sn = Hex.of(r.sn),
                                                pwd = Hex.of(pwd),
                                                ident = identInput.ifEmpty { "" },
                                                btName = key1,
                                                authParam = Hex.of(r.authParam),
                                                advVersion = null,
                                                model = null,
                                                createdAt = Date()
                                            )
                                        )
                                        toast("✅ 凭证有效")
                                    } else {
                                        toast("❌ 被拒（idx=${r.idx}），密码不是车当前存的那个")
                                    }
                                } catch (e: Exception) {
                                    toast("失败：${e.message}")
                                } finally {
                                    session.setBusy(false)
                                }
                            }
                        },
                        enabled = !busy && connected && pwdValid,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.VerifiedUser, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("用这个密码认证（0x5D）")
                    }
                    Spacer(Modifier.height(6.dp))
                    OutlinedButton(
                        onClick = {
                            pwdInput = randomPwdHex()
                            toast("已生成新密码")
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Casino, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("生成随机 16 字节密码")
                    }
                    Spacer(Modifier.height(6.dp))
                    Button(
                        onClick = {
                            val pwd = pwdBytes ?: return@Button
                            scope.launch {
                                session.setBusy(true)
                                try {
                                    val r = session.pair(key1 = key1, newPwd = pwd, advSNLen = advSNLen()) {
                                        toast("现在短按车上 P 键")
                                    }
                                    if (r.ok) {
                                        session.setCredential(
                                            Credential(
                                                sn = Hex.of(r.sn),
                                                pwd = Hex.of(pwd),
                                                ident = identInput.ifEmpty { "" },
                                                btName = key1,
                                                authParam = Hex.of(r.authParam),
                                                advVersion = null,
                                                model = null,
                                                createdAt = Date()
                                            )
                                        )
                                        toast("✅ 配对成功，凭证已生成")
                                    } else {
                                        toast("配对未完成（idx=${r.idx}）")
                                    }
                                } catch (e: Exception) {
                                    toast("失败：${e.message}")
                                } finally {
                                    session.setBusy(false)
                                }
                            }
                        },
                        enabled = !busy && connected && pwdValid,
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFE65100)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Key, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("配对：下发新密码后按车上 P 键")
                    }
                    if (busy) {
                        Spacer(Modifier.height(8.dp))
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                            Spacer(Modifier.width(8.dp))
                            Text("执行中…", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    if (connected) {
                        Spacer(Modifier.height(6.dp))
                        TextButton(
                            onClick = { session.disconnect() },
                            colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)
                        ) {
                            Text("断开连接")
                        }
                    }
                }
            }

            // ④ 凭证
            credential?.let { c ->
                item {
                    SectionCard(
                        title = "④ 凭证",
                        footer = "NinebotDash 填：SN / 密码 / 蓝牙名。密码就是 32 位 hex 那一串。"
                    ) {
                        KeyValueRow("SN", c.sn)
                        KeyValueRow("密码", c.pwd)
                        KeyValueRow("蓝牙名", c.btName)
                        if (!c.ident.isNullOrEmpty()) KeyValueRow("ident", c.ident)
                        KeyValueRow("authParam", c.authParam)
                        Spacer(Modifier.height(8.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            OutlinedButton(onClick = { copyText(" JSON", c.json) }) {
                                Text("复制 JSON")
                            }
                            OutlinedButton(onClick = { copyText("密码", c.pwd) }) {
                                Text("复制密码")
                            }
                        }
                        Spacer(Modifier.height(8.dp))
                        SelectionContainer {
                            Text(
                                c.json,
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace)
                            )
                        }
                    }
                }
            }

            // ⑤ 原始帧
            if (connected) {
                item {
                    SectionCard(
                        title = "⑤ 原始帧（V3 探测用，不加密）",
                        footer = "V3Auth(Gen3) 的车不答 Enc2 的 0x5B，改用 0x6005/0x6006。这里可以直接把整帧 hex 写进 NUS，看车回什么。"
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text("记录原始 RX", style = MaterialTheme.typography.bodyMedium)
                            Switch(checked = rawMode, onCheckedChange = { session.setRawMode(it) })
                        }
                        Spacer(Modifier.height(6.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            OutlinedTextField(
                                value = rawHex,
                                onValueChange = { rawHex = it },
                                placeholder = { Text("如 5AA5...") },
                                singleLine = true,
                                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                modifier = Modifier.weight(1f)
                            )
                            Spacer(Modifier.width(6.dp))
                            Button(
                                onClick = {
                                    scope.launch {
                                        try {
                                            session.sendRaw(rawHex)
                                            toast("已发送原始帧")
                                        } catch (e: Exception) {
                                            toast("发送失败：${e.message}")
                                        }
                                    }
                                },
                                enabled = !busy && connected && rawHex.isNotEmpty()
                            ) {
                                Text("发送")
                            }
                        }
                        if (rawLast.isNotEmpty()) {
                            Spacer(Modifier.height(6.dp))
                            SelectionContainer {
                                Text(
                                    rawLast,
                                    fontSize = 10.sp,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                        }
                        TextButton(onClick = { session.clearRawLast() }) {
                            Text("清空接收缓冲")
                        }
                    }
                }
            }

            // 日志
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f))
                ) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("日志", style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                            TextButton(onClick = { showLog = !showLog }) {
                                Text(if (showLog) "收起" else "展开")
                            }
                            TextButton(onClick = { copyText("日志", log.joinToString("\n")) }) {
                                Text("复制")
                            }
                        }
                        val tail = if (showLog) log.takeLast(40) else log.takeLast(1)
                        tail.forEach { line ->
                            Text(
                                line,
                                fontSize = 10.sp,
                                lineHeight = 13.sp,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }

            // 说明
            item {
                SectionCard(title = "说明") {
                    Text(
                        "流程：0x5B 取 authParam → 0x5D 用密码认证（idx=1 成功）。\n" +
                            "配对：0x5C 下发新密码 → 车回 idx=0 → 你短按车上 P 键 → 车回 idx=1 → 再 0x5D 认证。\n" +
                            "加密：Enc2（AES-128 自定义 CTR + CBC-MAC）。KEY = SHA1(前16B ‖ 后16B)[:16]，" +
                            "名用 UTF-8 最后 16 字节，authParam 用回包前 16 字节。",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}

@Composable
private fun SectionCard(
    title: String,
    footer: String? = null,
    content: @Composable () -> Unit
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        Text(
            title,
            style = MaterialTheme.typography.titleSmall,
            color = MaterialTheme.colorScheme.primary,
            modifier = Modifier.padding(start = 4.dp, bottom = 6.dp)
        )
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f))
        ) {
            Column(modifier = Modifier.padding(14.dp)) {
                content()
            }
        }
        if (footer != null) {
            Text(
                footer,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(start = 4.dp, top = 4.dp)
            )
        }
    }
}

@Composable
private fun KeyValueRow(k: String, v: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 2.dp),
        verticalAlignment = Alignment.Top
    ) {
        Text(
            k,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.width(88.dp)
        )
        SelectionContainer {
            Text(
                v,
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace)
            )
        }
    }
}
