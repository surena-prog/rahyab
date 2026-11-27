// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package app.rahyab.android.ui.theme

import android.app.Activity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.view.WindowCompat
import app.rahyab.android.R
import app.rahyab.android.data.ThemeMode

// Brand: Persian turquoise (firouzeh) + saffron, on slightly teal-tinted neutrals.
object Brand {
    val Turquoise = Color(0xFF006A6A)
    val TurquoiseLight = Color(0xFF4CDADA)
    val Saffron = Color(0xFFF6BE48)
    val SaffronDeep = Color(0xFF7C5800)
    val Lapis = Color(0xFF26619C)
    val Success = Color(0xFF1E8E5A)
    val SuccessDark = Color(0xFF6EDBA0)
}

private val Light = lightColorScheme(
    primary = Color(0xFF006A6A), onPrimary = Color.White,
    primaryContainer = Color(0xFF9CF1F0), onPrimaryContainer = Color(0xFF002020),
    secondary = Color(0xFF4A6363), onSecondary = Color.White,
    secondaryContainer = Color(0xFFCCE8E7), onSecondaryContainer = Color(0xFF051F1F),
    tertiary = Color(0xFF7C5800), onTertiary = Color.White,
    tertiaryContainer = Color(0xFFFFDEA6), onTertiaryContainer = Color(0xFF271900),
    error = Color(0xFFBA1A1A), onError = Color.White,
    errorContainer = Color(0xFFFFDAD6), onErrorContainer = Color(0xFF410002),
    background = Color(0xFFF7FAF9), onBackground = Color(0xFF191C1C),
    surface = Color(0xFFF7FAF9), onSurface = Color(0xFF191C1C),
    surfaceVariant = Color(0xFFDAE5E4), onSurfaceVariant = Color(0xFF3F4948),
    outline = Color(0xFF6F7979), outlineVariant = Color(0xFFBEC9C8),
    inverseSurface = Color(0xFF2D3131), inverseOnSurface = Color(0xFFEFF1F0),
    inversePrimary = Color(0xFF80D5D4),
    surfaceContainerLowest = Color(0xFFFFFFFF), surfaceContainerLow = Color(0xFFF1F4F3),
    surfaceContainer = Color(0xFFEBEFEE), surfaceContainerHigh = Color(0xFFE6E9E8),
    surfaceContainerHighest = Color(0xFFE0E3E2),
    surfaceBright = Color(0xFFF7FAF9), surfaceDim = Color(0xFFD7DBDA),
)

private val Dark = darkColorScheme(
    primary = Color(0xFF80D5D4), onPrimary = Color(0xFF003737),
    primaryContainer = Color(0xFF004F4F), onPrimaryContainer = Color(0xFF9CF1F0),
    secondary = Color(0xFFB0CCCB), onSecondary = Color(0xFF1B3534),
    secondaryContainer = Color(0xFF324B4B), onSecondaryContainer = Color(0xFFCCE8E7),
    tertiary = Color(0xFFF6BE48), onTertiary = Color(0xFF412D00),
    tertiaryContainer = Color(0xFF5E4200), onTertiaryContainer = Color(0xFFFFDEA6),
    error = Color(0xFFFFB4AB), onError = Color(0xFF690005),
    errorContainer = Color(0xFF93000A), onErrorContainer = Color(0xFFFFDAD6),
    background = Color(0xFF0E1514), onBackground = Color(0xFFDDE4E3),
    surface = Color(0xFF0E1514), onSurface = Color(0xFFDDE4E3),
    surfaceVariant = Color(0xFF3F4948), onSurfaceVariant = Color(0xFFBEC9C8),
    outline = Color(0xFF889392), outlineVariant = Color(0xFF3F4948),
    inverseSurface = Color(0xFFDDE4E3), inverseOnSurface = Color(0xFF2B3231),
    inversePrimary = Color(0xFF006A6A),
    surfaceContainerLowest = Color(0xFF090F0F), surfaceContainerLow = Color(0xFF161D1D),
    surfaceContainer = Color(0xFF1A2121), surfaceContainerHigh = Color(0xFF252B2B),
    surfaceContainerHighest = Color(0xFF303636),
    surfaceBright = Color(0xFF343B3A), surfaceDim = Color(0xFF0E1514),
)

val Vazirmatn = FontFamily(
    Font(R.font.vazirmatn_regular, FontWeight.Normal),
    Font(R.font.vazirmatn_medium, FontWeight.Medium),
    Font(R.font.vazirmatn_semibold, FontWeight.SemiBold),
    Font(R.font.vazirmatn_bold, FontWeight.Bold),
    Font(R.font.vazirmatn_black, FontWeight.Black),
)

private fun TextStyle.v(weight: FontWeight? = null) = copy(fontFamily = Vazirmatn, fontWeight = weight ?: fontWeight)

private val Base = Typography()
private val RahyabTypography = Typography(
    displayLarge = Base.displayLarge.v(FontWeight.Bold),
    displayMedium = Base.displayMedium.v(FontWeight.Bold),
    displaySmall = Base.displaySmall.v(FontWeight.Bold),
    headlineLarge = Base.headlineLarge.v(FontWeight.Bold),
    headlineMedium = Base.headlineMedium.v(FontWeight.Bold),
    headlineSmall = Base.headlineSmall.v(FontWeight.SemiBold),
    titleLarge = Base.titleLarge.v(FontWeight.SemiBold),
    titleMedium = Base.titleMedium.v(FontWeight.SemiBold),
    titleSmall = Base.titleSmall.v(FontWeight.Medium),
    bodyLarge = Base.bodyLarge.v(),
    bodyMedium = Base.bodyMedium.v(),
    bodySmall = Base.bodySmall.v(),
    labelLarge = Base.labelLarge.v(FontWeight.Medium),
    labelMedium = Base.labelMedium.v(FontWeight.Medium),
    labelSmall = Base.labelSmall.v(FontWeight.Medium),
)

private val RahyabShapes = Shapes(
    extraSmall = RoundedCornerShape(6.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(32.dp),
)

@Composable
fun isDark(mode: ThemeMode): Boolean = when (mode) {
    ThemeMode.SYSTEM -> isSystemInDarkTheme()
    ThemeMode.LIGHT -> false
    ThemeMode.DARK -> true
}

@Composable
fun RahyabTheme(mode: ThemeMode = ThemeMode.SYSTEM, content: @Composable () -> Unit) {
    val dark = isDark(mode)
    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as? Activity)?.window ?: return@SideEffect
            WindowCompat.getInsetsController(window, view).apply {
                isAppearanceLightStatusBars = !dark
                isAppearanceLightNavigationBars = !dark
            }
        }
    }
    MaterialTheme(
        colorScheme = if (dark) Dark else Light,
        typography = RahyabTypography,
        shapes = RahyabShapes,
        content = content,
    )
}

/** Success color that reads well in both themes. */
@Composable
fun successColor(): Color = if (MaterialTheme.colorScheme.background.luminanceIsDark()) Brand.SuccessDark else Brand.Success

private fun Color.luminanceIsDark() = (0.299 * red + 0.587 * green + 0.114 * blue) < 0.5
