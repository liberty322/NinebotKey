package com.ninebot.key

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.ninebot.key.ble.NinebotSession
import com.ninebot.key.model.Discovered
import com.ninebot.key.ui.MainScreen
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {

    private lateinit var session: NinebotSession
    private var pendingAction: (() -> Unit)? = null

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { grants ->
        val allGranted = grants.values.all { it }
        if (allGranted) {
            pendingAction?.invoke()
            pendingAction = null
        } else {
            pendingAction = null
            Toast.makeText(this, "需要蓝牙权限才能扫描/连接车辆", Toast.LENGTH_LONG).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        session = NinebotSession(applicationContext)

        setContent {
            MaterialTheme {
                Surface {
                    MainScreen(
                        session = session,
                        onRequestScan = {
                            withBlePermissions { session.startScan() }
                        },
                        onRequestConnect = { d: Discovered ->
                            withBlePermissions {
                                lifecycleScope.launch {
                                    session.setBusy(true)
                                    try {
                                        session.connect(d)
                                        Toast.makeText(this@MainActivity, "已连接，可读认证参数", Toast.LENGTH_SHORT).show()
                                    } catch (e: Exception) {
                                        Toast.makeText(this@MainActivity, "连接失败：${e.message}", Toast.LENGTH_SHORT).show()
                                    } finally {
                                        session.setBusy(false)
                                    }
                                }
                            }
                        }
                    )
                }
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        session.stopScan()
        session.disconnect()
    }

    private fun requiredPermissions(): Array<String> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            arrayOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT
            )
        } else {
            arrayOf(
                Manifest.permission.ACCESS_FINE_LOCATION,
                Manifest.permission.ACCESS_COARSE_LOCATION
            )
        }
    }

    private fun withBlePermissions(action: () -> Unit) {
        val missing = requiredPermissions().filter {
            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
        }
        if (missing.isEmpty()) {
            action()
        } else {
            pendingAction = action
            permissionLauncher.launch(missing.toTypedArray())
        }
    }
}
