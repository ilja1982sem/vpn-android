package com.v2ray.ang.ui.main

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle

@Composable
fun OneButtonScreen(mainViewModel: MainViewModel, onToggle: () -> Unit) {
    val state by mainViewModel.uiState.collectAsStateWithLifecycle()
    LaunchedEffect(state.isRunning) {
        if (state.isRunning) mainViewModel.testCurrentServerRealPing()
    }
    val result = (state.status as? MainStatus.ConnectionTest)?.result
    val statusText = when {
        !state.isRunning -> "VPN отключён"
        result != null && result.delayMillis >= 0 -> "Подключено"
        result != null -> "Нет доступа через VPN"
        else -> "Проверяем соединение…"
    }
    LaunchedEffect(statusText) {
        android.util.Log.i("ManagedVPN", when {
            !state.isRunning -> "STOPPED"
            result == null -> "CHECKING"
            result.delayMillis >= 0 -> "HEALTH_OK"
            else -> "HEALTH_FAILED"
        })
    }
    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Text("Cloud VPN", style = MaterialTheme.typography.headlineMedium)
        Text(
            statusText,
            modifier = Modifier.padding(vertical = 24.dp).testTag("vpn_status")
        )
        Button(onClick = onToggle, modifier = Modifier.size(160.dp).testTag("vpn_toggle")) {
            Text(if (state.isRunning) "Отключить" else "Подключить")
        }
    }
}
