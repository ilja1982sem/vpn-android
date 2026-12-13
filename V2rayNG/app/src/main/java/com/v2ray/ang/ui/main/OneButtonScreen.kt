package com.v2ray.ang.ui.main

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import com.v2ray.ang.handler.RougeUpdater
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.CancellationException
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.v2ray.ang.BuildConfig
import com.v2ray.ang.R

private val Rouge = Color(0xFFC81D38)

@Composable
fun OneButtonScreen(mainViewModel: MainViewModel, onToggle: () -> Unit) {
    val state by mainViewModel.uiState.collectAsStateWithLifecycle()
    LaunchedEffect(state.isRunning) {
        if (state.isRunning) mainViewModel.testCurrentServerRealPing()
    }
    val result = (state.status as? MainStatus.ConnectionTest)?.result
    val healthy = state.isRunning && result != null && result.delayMillis >= 0
    val failed = state.isRunning && result != null && result.delayMillis < 0
    val statusText = when {
        !state.isRunning -> "VPN отключён"
        healthy -> "Подключено"
        failed -> "Нет доступа через VPN"
        else -> "Проверяем соединение…"
    }
    LaunchedEffect(statusText) {
        android.util.Log.i("ManagedVPN", when {
            !state.isRunning -> "STOPPED"
            result == null -> "CHECKING"
            healthy -> "HEALTH_OK"
            else -> "HEALTH_FAILED"
        })
    }

    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var update by remember { mutableStateOf<RougeUpdater.Release?>(null) }
    var dismissed by remember { mutableStateOf<Long?>(null) }
    var updating by remember { mutableStateOf(false) }
    var progress by remember { mutableIntStateOf(0) }
    var updateMessage by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(state.isRunning) {
        while (true) {
            try {
                update = withContext(Dispatchers.IO) { RougeUpdater.check(context) }
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { /* Keep the VPN usable when the release channel is unavailable. */ }
            delay(6 * 60 * 60 * 1000L)
        }
    }

    val dark = isSystemInDarkTheme()
    val background = if (dark) Color(0xFF161619) else Color(0xFFF5F4F4)
    val foreground = if (dark) Color.White else Color(0xFF161619)
    val secondary = if (dark) Color(0xFFB5B5BC) else Color(0xFF64646B)
    val accent = if (dark) Color(0xFFFF7184) else Rouge
    val statusColor = when {
        healthy -> if (dark) Color(0xFF72D7AF) else Color(0xFF21774E)
        failed -> accent
        else -> secondary
    }
    Column(
        modifier = Modifier.fillMaxSize().background(background).safeDrawingPadding()
            .verticalScroll(rememberScrollState()).padding(horizontal = 24.dp, vertical = 32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Image(painterResource(R.drawable.rouge_launcher), contentDescription = null,
            modifier = Modifier.size(72.dp))
        Spacer(Modifier.height(12.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("rouge", color = foreground, style = MaterialTheme.typography.headlineLarge,
                fontWeight = FontWeight.Bold)
            Text("vpn", color = accent, style = MaterialTheme.typography.headlineLarge,
                fontWeight = FontWeight.Medium)
        }
        Text("Freedom in one touch.", color = secondary,
            style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center)
        Spacer(Modifier.height(48.dp))
        Text(statusText, color = statusColor, style = MaterialTheme.typography.titleMedium,
            textAlign = TextAlign.Center, modifier = Modifier.testTag("vpn_status"))
        Spacer(Modifier.height(24.dp))
        val buttonColor = if (healthy) Color(0xFF21774E) else Rouge
        Button(
            onClick = onToggle,
            modifier = Modifier.size(160.dp).testTag("vpn_toggle")
                .border(3.dp, if (healthy) statusColor else accent, CircleShape),
            shape = CircleShape,
            colors = ButtonDefaults.buttonColors(containerColor = buttonColor, contentColor = Color.White),
            contentPadding = PaddingValues(12.dp)
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Icon(painterResource(R.drawable.rouge_power), contentDescription = null,
                    modifier = Modifier.size(46.dp))
                Spacer(Modifier.height(12.dp))
                Text(if (state.isRunning) "Отключить" else "Подключить",
                    style = MaterialTheme.typography.labelLarge)
            }
        }
        Spacer(Modifier.height(22.dp))
        Text("Турция", color = secondary, style = MaterialTheme.typography.bodyMedium)
        val release = update
        if (release != null && dismissed != release.code) {
            Spacer(Modifier.height(24.dp))
            Card(colors = CardDefaults.cardColors(containerColor =
                if (dark) Color(0xFF28282D) else Color(0xFFFFFFFF)),
                modifier = Modifier.fillMaxWidth().widthIn(max = 400.dp)) {
                Column(Modifier.padding(16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Text("Доступно обновление " + release.name, color = foreground,
                        style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center)
                    Spacer(Modifier.height(8.dp))
                    Button(enabled = !updating, colors = ButtonDefaults.buttonColors(containerColor = Rouge,
                        contentColor = Color.White), onClick = {
                        if (!RougeUpdater.canInstall(context)) {
                            updateMessage = "Разрешите установку из этого источника и нажмите «Обновить» ещё раз."
                            RougeUpdater.requestInstallPermission(context)
                        } else {
                            scope.launch {
                                updating = true
                                progress = 0
                                updateMessage = null
                                try {
                                    val apk = withContext(Dispatchers.IO) {
                                        RougeUpdater.download(context, release) { pct -> progress = pct }
                                    }
                                    RougeUpdater.install(context, apk)
                                } catch (e: CancellationException) { throw e }
                                catch (_: Exception) {
                                    updateMessage = "Не удалось обновить приложение. Попробуйте ещё раз."
                                } finally { updating = false }
                            }
                        }
                    }) { Text(if (updating) "Загрузка $progress%" else "Обновить") }
                    updateMessage?.let { Text(it, color = secondary, textAlign = TextAlign.Center) }
                    TextButton(enabled = !updating, onClick = { dismissed = release.code }) {
                        Text("Позже", color = secondary)
                    }
                }
            }
        }
        Spacer(Modifier.height(48.dp))
        Text("Версия " + BuildConfig.VERSION_NAME, color = secondary,
            style = MaterialTheme.typography.labelMedium)
    }
}
