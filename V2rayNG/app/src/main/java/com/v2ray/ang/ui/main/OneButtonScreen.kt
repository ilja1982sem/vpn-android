package com.v2ray.ang.ui.main

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.v2ray.ang.BuildConfig
import com.v2ray.ang.R

private val Rouge = Color(0xFFC81D38)
private val ConnectedGreen = Color(0xFF21774E)

@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun OneButtonScreen(mainViewModel: MainViewModel, preparing: Boolean, stopping: Boolean, onToggle: () -> Unit) {
    val state by mainViewModel.uiState.collectAsStateWithLifecycle()
    val settings by mainViewModel.rouge.collectAsStateWithLifecycle()
    var settingsOpen by rememberSaveable { mutableStateOf(false) }
    BackHandler(enabled = settingsOpen) { settingsOpen = false }
    LaunchedEffect(Unit) { mainViewModel.onAction(MainAction.InitializeRouge) }
    LaunchedEffect(state.isRunning) {
        if (state.isRunning) mainViewModel.onAction(MainAction.RougeAutoCheck)
    }
    val result = (state.status as? MainStatus.ConnectionTest)?.result
    val healthy = state.isRunning && result != null && result.delayMillis >= 0
    val failed = state.isRunning && result != null && result.delayMillis < 0
    val dark = settings.dark ?: isSystemInDarkTheme()
    val background = if (dark) Color(0xFF161619) else Color(0xFFF5F4F4)
    val foreground = if (dark) Color.White else Color(0xFF161619)
    val secondary = if (dark) Color(0xFFC2C2C5) else Color(0xFF64646B)
    val accent = if (dark) Color(0xFFE04A61) else Rouge
    val line = if (dark) Color(0xFF7B7B81) else Color(0xFF76767E)
    val selection = if (dark) Color(0xFF2C222D) else Color(0xFFFBE3E3)
    val statusText = stringResource(when {
        preparing -> R.string.rouge_connecting
        !state.isRunning -> R.string.rouge_disconnected
        healthy -> R.string.rouge_connected
        failed -> R.string.rouge_unavailable
        else -> R.string.rouge_checking
    })
    LaunchedEffect(state.isRunning, healthy, failed) {
        android.util.Log.i("ManagedVPN", when {
            !state.isRunning -> "STOPPED"
            healthy -> "HEALTH_OK"
            failed -> "HEALTH_FAILED"
            else -> "CHECKING"
        })
    }

    Column(
        modifier = Modifier.fillMaxSize().semantics { testTagsAsResourceId = true }.background(background).safeDrawingPadding()
            .padding(horizontal = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Box(Modifier.fillMaxWidth().height(56.dp)) {
            if (settingsOpen) {
                Text(stringResource(R.string.title_settings), color = foreground,
                    modifier = Modifier.align(Alignment.Center), style = MaterialTheme.typography.titleLarge)
                val close = stringResource(R.string.rouge_close_settings)
                IconButton(onClick = { settingsOpen = false }, modifier = Modifier.align(Alignment.CenterEnd)
                    .semantics { contentDescription = close }.testTag("rouge_close")) {
                    Text("×", color = foreground, style = MaterialTheme.typography.headlineSmall)
                }
            } else {
                val open = stringResource(R.string.title_settings)
                IconButton(onClick = { settingsOpen = true }, modifier = Modifier.align(Alignment.CenterEnd)
                    .semantics { contentDescription = open }.testTag("rouge_settings")) {
                    Icon(painterResource(R.drawable.ic_more_vert_24dp),
                        contentDescription = null, tint = foreground)
                }
            }
        }
        if (settingsOpen) {
            Column(
                modifier = Modifier.weight(1f).widthIn(max = 440.dp).fillMaxWidth().verticalScroll(rememberScrollState())
                    .padding(top = 20.dp, bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                val modeEnabled = settings.modeEnabled(state.isRunning, preparing || stopping)
                Row(Modifier.fillMaxWidth().selectableGroup(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    RougeChoice(stringResource(R.string.rouge_all_sites), settings.full, modeEnabled,
                        foreground, accent, line, selection, Modifier.weight(1f).testTag("rouge_full")) {
                        mainViewModel.onAction(MainAction.RougeMode(true))
                    }
                    RougeChoice(stringResource(R.string.rouge_foreign_sites), !settings.full, modeEnabled,
                        foreground, accent, line, selection, Modifier.weight(1f).testTag("rouge_split")) {
                        mainViewModel.onAction(MainAction.RougeMode(false))
                    }
                }
                Row(Modifier.fillMaxWidth().selectableGroup(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    RougeChoice(stringResource(R.string.rouge_light), !dark, settings.themeEnabled,
                        foreground, accent, line, selection, Modifier.weight(1f).testTag("rouge_light")) {
                        mainViewModel.onAction(MainAction.RougeTheme(false))
                    }
                    RougeChoice(stringResource(R.string.rouge_dark), dark, settings.themeEnabled,
                        foreground, accent, line, selection, Modifier.weight(1f).testTag("rouge_dark")) {
                        mainViewModel.onAction(MainAction.RougeTheme(true))
                    }
                }
                RougeChoice(stringResource(R.string.rouge_check), null, state.isRunning && !state.isTesting && !stopping,
                    foreground, accent, line, selection, Modifier.fillMaxWidth().testTag("rouge_check")) {
                    mainViewModel.onAction(MainAction.RougeCheck)
                }
                if (settings.showCheck && state.isRunning) {
                    val summary = if (state.isTesting || result == null) stringResource(R.string.rouge_checking)
                        else if (result.delayMillis < 0) stringResource(R.string.rouge_unavailable)
                        else if (result.ipAddress.isNullOrBlank()) stringResource(R.string.rouge_ip_unknown)
                        else stringResource(R.string.rouge_ip_result, result.ipAddress)
                    Text(summary, color = secondary, modifier = Modifier.fillMaxWidth(),
                        textAlign = TextAlign.Center, style = MaterialTheme.typography.bodyMedium)
                }
                settings.release?.let { release ->
                    RougeChoice(
                        if (settings.updating) stringResource(R.string.rouge_download_progress, settings.progress)
                        else stringResource(R.string.rouge_update, release.name),
                        null, settings.updateEnabled, foreground, accent, line, selection,
                        Modifier.fillMaxWidth().testTag("rouge_update")
                    ) { mainViewModel.onAction(MainAction.RougeUpdate) }
                }
            }
            Text(stringResource(R.string.rouge_version, BuildConfig.VERSION_NAME), color = secondary,
                modifier = Modifier.padding(vertical = 16.dp).testTag("rouge_version"), style = MaterialTheme.typography.bodySmall)
        } else {
            Box(Modifier.weight(1f).fillMaxWidth()) {
                Column(
                    Modifier.align(Alignment.Center).fillMaxWidth().verticalScroll(rememberScrollState()),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Image(painterResource(R.drawable.rouge_launcher), contentDescription = null,
                        modifier = Modifier.size(72.dp))
                    Spacer(Modifier.height(12.dp))
                    BoxWithConstraints(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                        // Double the standard 32sp headline, reducing it only when the screen is narrow.
                        // Let the label wrap naturally at enlarged accessibility font scales.
                        val brandSize = minOf(64f, maxWidth.value / 5.2f)
                        val brand = stringResource(R.string.rouge_brand)
                        val suffix = stringResource(R.string.rouge_suffix)
                        Text(
                            buildAnnotatedString {
                                withStyle(SpanStyle(fontWeight = FontWeight.Bold)) { append(brand) }
                                append(" ")
                                withStyle(SpanStyle(fontWeight = FontWeight.Medium)) { append(suffix) }
                            },
                            color = foreground,
                            style = MaterialTheme.typography.headlineLarge.copy(
                                fontSize = brandSize.sp, lineHeight = (brandSize * 1.18f).sp
                            ),
                            textAlign = TextAlign.Center,
                            modifier = Modifier.fillMaxWidth().testTag("rouge_brand")
                        )
                    }
                    Spacer(Modifier.height(44.dp))
                    Text(statusText, color = if (healthy) {
                        if (dark) Color(0xFF72D7AF) else ConnectedGreen
                    } else secondary, style = MaterialTheme.typography.titleMedium,
                        textAlign = TextAlign.Center, modifier = Modifier.testTag("vpn_status"))
                    Spacer(Modifier.height(24.dp))
                    Button(
                        onClick = onToggle, enabled = !preparing && !stopping && !settings.saving,
                        modifier = Modifier.size(160.dp).testTag("vpn_toggle")
                            .border(3.dp, if (healthy) ConnectedGreen else accent, CircleShape),
                        shape = CircleShape,
                        colors = ButtonDefaults.buttonColors(containerColor = if (healthy) ConnectedGreen else Rouge,
                            contentColor = Color.White, disabledContainerColor = if (healthy) ConnectedGreen else Rouge, disabledContentColor = Color.White),
                        contentPadding = PaddingValues(12.dp)
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            if (preparing || stopping || (state.isRunning && result == null)) {
                                CircularProgressIndicator(modifier = Modifier.size(46.dp), color = Color.White)
                            } else {
                                Icon(painterResource(R.drawable.rouge_power), contentDescription = null,
                                    modifier = Modifier.size(46.dp))
                            }
                            Spacer(Modifier.height(12.dp))
                            Text(stringResource(if (state.isRunning) R.string.rouge_disconnect else R.string.rouge_connect),
                                style = MaterialTheme.typography.labelLarge)
                        }
                    }
                }
            }
            Text(stringResource(R.string.rouge_slogan), color = secondary,
                modifier = Modifier.padding(vertical = 16.dp).testTag("rouge_slogan"), style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
private fun RougeChoice(label: String, chosen: Boolean?, enabled: Boolean,
                        foreground: Color, accent: Color, line: Color, selection: Color, modifier: Modifier,
                        onClick: () -> Unit) {
    val borderColor = if (chosen == false) line else accent
    val shape = RoundedCornerShape(8.dp)
    if (chosen != null) {
        // Mutually exclusive choices have real radio-selection semantics, without
        // requiring a visible radio icon. Android accessibility and UIAutomator
        // can inspect their checked/selected state on the same clickable node.
        Box(
            modifier = modifier.heightIn(min = 60.dp)
                .clip(shape)
                .background(if (chosen) selection else Color.Transparent)
                .border(if (chosen) 2.dp else 1.dp, borderColor, shape)
                .selectable(selected = chosen, enabled = enabled, role = Role.RadioButton, onClick = onClick)
                .padding(horizontal = 10.dp, vertical = 10.dp),
            contentAlignment = Alignment.Center
        ) {
            Text(label, color = if (enabled) foreground else foreground.copy(alpha = 0.72f),
                textAlign = TextAlign.Center, style = MaterialTheme.typography.labelLarge)
        }
    } else {
        OutlinedButton(
            onClick = onClick, enabled = enabled,
            modifier = modifier.heightIn(min = 60.dp),
            shape = shape, border = BorderStroke(1.dp, borderColor),
            colors = ButtonDefaults.outlinedButtonColors(contentColor = foreground,
                disabledContentColor = foreground.copy(alpha = 0.72f)),
            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 10.dp)
        ) {
            Text(label, textAlign = TextAlign.Center, style = MaterialTheme.typography.labelLarge)
        }
    }
}
