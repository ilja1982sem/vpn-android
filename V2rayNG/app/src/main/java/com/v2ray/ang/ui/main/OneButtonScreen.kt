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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle

@Composable
fun OneButtonScreen(mainViewModel: MainViewModel, onToggle: () -> Unit) {
    val state by mainViewModel.uiState.collectAsStateWithLifecycle()
    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Text("Cloud VPN", style = MaterialTheme.typography.headlineMedium)
        Text(
            if (state.isRunning) "VPN запущен" else "VPN отключён",
            modifier = Modifier.padding(vertical = 24.dp).testTag("vpn_status")
        )
        Button(onClick = onToggle, modifier = Modifier.size(160.dp).testTag("vpn_toggle")) {
            Text(if (state.isRunning) "Отключить" else "Подключить")
        }
    }
}
