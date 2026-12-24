package app.sealproof.android.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

object SealColors {
    val Base = Color(0xFF000000)
    val Card = Color(0xFF181818)
    val Panel = Color(0xFF1F1F1F)
    val Subtle = Color(0xFF272727)
    val Strong = Color(0xFF313131)
    val Obsidian = Color(0xFF131209)
    val InkPrimary = Color(0xFFFFFFFF)
    val InkSecondary = Color(0xFFB3B3B3)
    val InkMuted = Color(0xFF8A8A8A)
    val InkFaint = Color(0xFF525252)
}

private val SealDarkColorScheme = darkColorScheme(
    primary = SealColors.InkPrimary,
    onPrimary = SealColors.Base,
    secondary = SealColors.Panel,
    onSecondary = SealColors.InkPrimary,
    background = SealColors.Base,
    onBackground = SealColors.InkPrimary,
    surface = SealColors.Card,
    onSurface = SealColors.InkPrimary,
    surfaceVariant = SealColors.Panel,
    onSurfaceVariant = SealColors.InkSecondary,
    outline = SealColors.Subtle,
    outlineVariant = SealColors.Strong,
)

@Composable
fun SealProofTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = SealDarkColorScheme,
        content = content
    )
}
