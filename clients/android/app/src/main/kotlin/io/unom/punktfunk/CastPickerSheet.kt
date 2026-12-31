package io.unom.punktfunk

import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Cast
import androidx.compose.material.icons.filled.CastConnected
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Smartphone
import androidx.compose.material.icons.filled.Tv
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.unom.punktfunk.kit.R
import io.unom.punktfunk.kit.cast.CastDiscovery
import io.unom.punktfunk.kit.cast.CastNetwork
import io.unom.punktfunk.kit.cast.CastTarget

/** Process-wide pre-stream and active Cast target selection shared by Touch and Console shells. */
object CastSelection {
    var target by mutableStateOf<CastTarget?>(null)

    /** Return the selected Cast target on handhelds, or `null` on Android TV devices. */
    fun forStream(context: Context): CastTarget? {
        if (isTvDevice(context)) return null
        // Ensure the non-VPN network tracker is warm before dialing.
        CastNetwork.shared(context)
        return target
    }
}

/** Top-bar Cast action for Touch UI (`ConnectGrid` and `TouchLibrary`). */
@Composable
fun CastTopBarButton(
    target: CastTarget?,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val a11y = stringResource(R.string.android_cast_a11y)
    if (target == null) {
        IconButton(onClick = onClick, modifier = modifier) {
            Icon(Icons.Filled.Cast, contentDescription = a11y)
        }
    } else {
        FilterChip(
            selected = true,
            onClick = onClick,
            label = {
                Text(
                    target.name,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            },
            leadingIcon = {
                Icon(
                    Icons.Filled.CastConnected,
                    contentDescription = a11y,
                    modifier = Modifier.size(18.dp),
                )
            },
            modifier = modifier.widthIn(max = 180.dp).padding(end = 4.dp),
        )
    }
}

/** Compact overlay pill for `SkiaConsoleShell` on phones and tablets with a controller attached. */
@Composable
fun CastConsolePill(
    target: CastTarget?,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val label = if (target != null) {
        stringResource(R.string.android_cast_active_chip, target.name)
    } else {
        stringResource(R.string.ring_cast)
    }
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(20.dp))
            .background(Color.Black.copy(alpha = 0.58f))
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Icon(
            imageVector = if (target != null) Icons.Filled.CastConnected else Icons.Filled.Cast,
            contentDescription = stringResource(R.string.android_cast_a11y),
            tint = Color.White,
            modifier = Modifier.size(16.dp),
        )
        Text(
            label,
            color = Color.White,
            fontSize = 13.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.widthIn(max = 180.dp),
        )
    }
}

/**
 * Modal Cast receiver picker used both pre-stream and mid-stream. Runs `_googlecast._tcp` mDNS
 * discovery while open, supports manual IP entry, and suspends `SkiaConsoleShell`'s raw pad capture
 * so controller D-pad focus navigates the dialog.
 */
@Composable
fun CastPickerSheet(
    current: CastTarget?,
    onSelect: (CastTarget?) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val activity = context as? MainActivity
    val discovery = remember { CastDiscovery.shared(context) }
    var targets by remember { mutableStateOf(discovery.manualTargets()) }
    var manualOpen by remember { mutableStateOf(false) }

    DisposableEffect(discovery) {
        CastNetwork.shared(context)
        val listener: (List<CastTarget>) -> Unit = { targets = it }
        discovery.addListener(listener)
        onDispose { discovery.removeListener(listener) }
    }

    // Suspend any underlying Skia console pad probe so Compose's dialog focus handles D-pad/A/B.
    DisposableEffect(activity) {
        if (activity == null) return@DisposableEffect onDispose {}
        val probes = MainActivity.PadProbes(key = { false }, motion = { false })
        activity.pushPadProbes(probes)
        onDispose { activity.removePadProbes(probes) }
    }

    if (manualOpen) {
        ManualCastIpDialog(
            onConfirm = { addr, name ->
                val added = discovery.addManual(addr, name)
                if (added != null) {
                    manualOpen = false
                    onSelect(added)
                }
            },
            onDismiss = { manualOpen = false },
        )
        return
    }

    val firstFocus = remember { FocusRequester() }
    LaunchedEffect(Unit) { runCatching { firstFocus.requestFocus() } }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.android_cast_title)) },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 360.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                // Option 0: This device (local decode & display).
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(MaterialTheme.shapes.medium)
                        .focusRequester(firstFocus)
                        .clickable { onSelect(null) }
                        .padding(horizontal = 8.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(selected = current == null, onClick = null)
                    Spacer(Modifier.width(8.dp))
                    Icon(Icons.Filled.Smartphone, contentDescription = null, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            stringResource(R.string.android_cast_this_device),
                            style = MaterialTheme.typography.bodyLarge,
                        )
                        Text(
                            stringResource(R.string.android_cast_this_device_hint),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }

                HorizontalDivider(Modifier.padding(vertical = 4.dp))

                if (targets.isEmpty()) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 12.dp, horizontal = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        Text(
                            stringResource(R.string.android_cast_searching),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.weight(1f),
                        )
                        TextButton(onClick = { discovery.rescan() }) {
                            Text(stringResource(R.string.hosts_rescan))
                        }
                    }
                } else {
                    for (t in targets) {
                        val isSelected = current != null && (
                            current.id == t.id ||
                                (current.host.equals(t.host, ignoreCase = true) && current.port == t.port)
                            )
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(MaterialTheme.shapes.medium)
                                .clickable { onSelect(t) }
                                .padding(horizontal = 8.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(selected = isSelected, onClick = null)
                            Spacer(Modifier.width(8.dp))
                            Icon(Icons.Filled.Tv, contentDescription = null, modifier = Modifier.size(20.dp))
                            Spacer(Modifier.width(10.dp))
                            Column(Modifier.weight(1f)) {
                                Text(t.name, style = MaterialTheme.typography.bodyLarge)
                                val sub = t.model.ifEmpty { t.host }
                                Text(
                                    sub,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            if (t.manual) {
                                IconButton(
                                    onClick = {
                                        if (isSelected) onSelect(null)
                                        discovery.removeManual(t.id)
                                    },
                                ) {
                                    Icon(
                                        Icons.Filled.Close,
                                        contentDescription = stringResource(R.string.common_remove),
                                        modifier = Modifier.size(18.dp),
                                    )
                                }
                            }
                        }
                    }
                }

                HorizontalDivider(Modifier.padding(vertical = 4.dp))

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(MaterialTheme.shapes.medium)
                        .clickable { manualOpen = true }
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(20.dp))
                    Text(
                        stringResource(R.string.android_cast_manual_add),
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
            }
        },
        confirmButton = {
            if (current != null) {
                TextButton(onClick = { onSelect(null) }) {
                    Text(stringResource(R.string.android_cast_stop), color = MaterialTheme.colorScheme.error)
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.common_cancel))
            }
        },
    )
}

@Composable
private fun ManualCastIpDialog(
    onConfirm: (address: String, name: String) -> Unit,
    onDismiss: () -> Unit,
) {
    var address by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    val valid = remember(address) { CastDiscovery.parseHostPort(address) != null }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.android_cast_manual_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(
                    value = address,
                    onValueChange = { address = it },
                    label = { Text(stringResource(R.string.android_cast_manual_address)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text(stringResource(R.string.android_cast_manual_name)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            TextButton(
                onClick = { onConfirm(address, name) },
                enabled = valid,
            ) {
                Text(stringResource(R.string.common_select))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.common_cancel))
            }
        },
    )
}
