/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * SafePhone BD design system (Phase 5).
 * Matte black + deep red brand, neutral white/grey type, no neon,
 * no decorative gradients or glass effects. All spacing/typography
 * comes from these tokens so screens stay consistent.
 */
object Brand {
    // Phase 38: values come from design/tokens.json via generated
    // DesignTokens.kt — one source of truth for web + Android.
    val MatteBlack = DesignTokens.Background
    val MatteBackgroundSecondary = DesignTokens.BackgroundSecondary
    val MatteSurface = DesignTokens.Surface
    val MatteSurfaceVariant = DesignTokens.SurfaceElevated
    val DeepRed = DesignTokens.AccentStrong
    val DeepRedBright = DesignTokens.AccentText // red text on matte black (contrast-checked)
    val OffWhite = DesignTokens.TextPrimary
    val GreyOnDark = DesignTokens.TextSecondary
    val PaperWhite = DesignTokens.LightBackground
    val InkBlack = DesignTokens.LightTextPrimary
    val GreyOnLight = DesignTokens.LightTextSecondary
    val RiskHigh = DesignTokens.SeverityHigh
    val RiskHighOnDark = Color(0xFFFF8A80)
    val RiskMedium = Color(0xFFBF360C)
    val RiskMediumOnDark = Color(0xFFFFAB91)
    val RiskLow = DesignTokens.SeverityLow
    val RiskLowOnDark = Color(0xFFA5D6A7)
}

object Space {
    val xs = 4.dp
    val sm = 8.dp
    val md = 12.dp
    val lg = 16.dp
    val xl = 20.dp
    val cardPadding = 16.dp
    val screenPadding = 16.dp
    val touchTarget = DesignTokens.TouchTarget
}

enum class ThemeMode { SYSTEM, DARK, LIGHT }

fun resolveDark(mode: ThemeMode, systemDark: Boolean): Boolean = when (mode) {
    ThemeMode.SYSTEM -> systemDark
    ThemeMode.DARK -> true
    ThemeMode.LIGHT -> false
}

/** Migrate the old boolean "dark" preference; null = fresh install. */
fun migrateThemeMode(savedMode: String?, oldDark: Boolean?): ThemeMode = when (savedMode) {
    "dark" -> ThemeMode.DARK
    "light" -> ThemeMode.LIGHT
    "system" -> ThemeMode.SYSTEM
    else -> when (oldDark) {
        true -> ThemeMode.DARK
        false -> ThemeMode.LIGHT
        null -> ThemeMode.SYSTEM
    }
}

@Composable
fun SafePhoneTheme(mode: ThemeMode, content: @Composable () -> Unit) {
    val dark = resolveDark(mode, isSystemInDarkTheme())
    val scheme = if (dark) {
        darkColorScheme(
            primary = Brand.DeepRed, // blood red, white text 5.88:1 (Phase 38 premium)
            onPrimary = Brand.OffWhite,
            primaryContainer = Brand.DeepRed,
            onPrimaryContainer = Brand.OffWhite,
            background = Brand.MatteBlack,
            onBackground = Brand.OffWhite,
            surface = Brand.MatteSurface,
            onSurface = Brand.OffWhite,
            surfaceVariant = Brand.MatteSurfaceVariant,
            onSurfaceVariant = Brand.GreyOnDark,
            outline = DesignTokens.Border,
            error = Brand.RiskHighOnDark
        )
    } else {
        lightColorScheme(
            primary = Brand.DeepRed,
            onPrimary = Color.White,
            primaryContainer = Color(0xFFF9DEDC),
            onPrimaryContainer = Color(0xFF410E0B),
            background = Brand.PaperWhite,
            onBackground = Brand.InkBlack,
            surface = Color.White,
            onSurface = Brand.InkBlack,
            surfaceVariant = Color(0xFFECEEF0),
            onSurfaceVariant = Brand.GreyOnLight,
            outline = Color(0xFF9AA0A6),
            error = Brand.RiskHigh
        )
    }
    val typography = Typography(
        headlineSmall = TextStyle(fontSize = 22.sp, lineHeight = 30.sp, fontWeight = FontWeight.Bold),
        titleLarge = TextStyle(fontSize = 19.sp, lineHeight = 27.sp, fontWeight = FontWeight.Bold),
        titleMedium = TextStyle(fontSize = 16.sp, lineHeight = 24.sp, fontWeight = FontWeight.SemiBold),
        bodyLarge = TextStyle(fontSize = 16.sp, lineHeight = 25.sp),
        bodyMedium = TextStyle(fontSize = 14.sp, lineHeight = 22.sp),
        bodySmall = TextStyle(fontSize = 12.sp, lineHeight = 18.sp),
        labelLarge = TextStyle(fontSize = 15.sp, lineHeight = 21.sp, fontWeight = FontWeight.SemiBold)
    )
    MaterialTheme(colorScheme = scheme, typography = typography, content = content)
}

@Composable
fun riskColor(level: RiskLevel): Color {
    val dark = MaterialTheme.colorScheme.background == Brand.MatteBlack
    return when (level) {
        RiskLevel.HIGH -> if (dark) Brand.RiskHighOnDark else Brand.RiskHigh
        RiskLevel.MEDIUM -> if (dark) Brand.RiskMediumOnDark else Brand.RiskMedium
        RiskLevel.LOW -> if (dark) Brand.RiskLowOnDark else Brand.RiskLow
    }
}

@Composable
fun severityColor(severity: Severity): Color {
    val dark = MaterialTheme.colorScheme.background == Brand.MatteBlack
    return when (severity) {
        Severity.CRITICAL, Severity.HIGH -> if (dark) Brand.RiskHighOnDark else Brand.RiskHigh
        Severity.MEDIUM -> if (dark) Brand.RiskMediumOnDark else Brand.RiskMedium
        Severity.LOW -> if (dark) Brand.RiskLowOnDark else Brand.RiskLow
        Severity.INFO -> MaterialTheme.colorScheme.primary
    }
}

@Composable
fun SectionHeader(text: String, modifier: Modifier = Modifier) {
    Row(modifier, verticalAlignment = Alignment.CenterVertically) {
        Box(
            Modifier.size(width = 4.dp, height = 22.dp)
                .clip(RoundedCornerShape(2.dp))
                .background(DesignTokens.AccentHover)
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text,
            style = MaterialTheme.typography.titleLarge,
            modifier = Modifier.semantics { heading() }
        )
    }
}

@Composable
fun BrandCard(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Card(
        modifier.fillMaxWidth().border(
            1.dp,
            DesignTokens.Accent.copy(alpha = 0.28f),
            RoundedCornerShape(DesignTokens.RadiusLg)
        ),
        shape = RoundedCornerShape(DesignTokens.RadiusLg),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 4.dp)
    ) {
        Column(
            Modifier.padding(Space.cardPadding),
            verticalArrangement = Arrangement.spacedBy(Space.sm)
        ) { content() }
    }
}

@Composable
fun PrimaryAction(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.fillMaxWidth().heightIn(min = DesignTokens.ControlHeight),
        shape = RoundedCornerShape(12.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = Brand.DeepRed,
            contentColor = Color.White
        )
    ) { Text(text, style = MaterialTheme.typography.labelLarge) }
}

@Composable
fun SecondaryAction(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true
) {
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.heightIn(min = Space.touchTarget),
        shape = RoundedCornerShape(12.dp)
    ) { Text(text) }
}

/** Score ring: a plain bordered circle, value from real scan data only. */
@Composable
fun ScoreRing(score: Int, level: RiskLevel, caption: String) {
    val color = riskColor(level)
    Box(
        Modifier.size(136.dp).clip(CircleShape).border(6.dp, color, CircleShape)
            .semantics {
                contentDescription = caption
                stateDescription = "$score / 100"
            },
        contentAlignment = Alignment.Center
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text("$score", fontSize = 42.sp, fontWeight = FontWeight.Bold, color = color)
            Text("/100", style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
fun SeverityChip(severity: Severity, label: String) {
    val color = severityColor(severity)
    Box(
        Modifier.clip(RoundedCornerShape(50))
            .background(color.copy(alpha = 0.14f))
            .border(1.dp, color, RoundedCornerShape(50))
            .padding(horizontal = 10.dp, vertical = 4.dp)
            .semantics { contentDescription = label }
    ) {
        Text(label, fontSize = 12.sp, fontWeight = FontWeight.Bold, color = color)
    }
}

@Composable
fun StateMessage(title: String, body: String) {
    BrandCard {
        Text(title, style = MaterialTheme.typography.titleMedium)
        Text(body, style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
fun ShortcutRow(
    title: String,
    subtitle: String,
    actionLabel: String,
    onClick: () -> Unit
) {
    BrandCard {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(Space.xs)) {
                Text(title, style = MaterialTheme.typography.titleMedium)
                Text(subtitle, style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Spacer(Modifier.width(Space.sm))
            SecondaryAction(actionLabel, onClick)
        }
    }
}

/** Phase 39B: settings/tools list row — colored circular badge,
 *  title + subtitle, chevron (reference mobile list language). */
@Composable
fun SettingsRow(
    badgeText: String,
    badgeColor: Color,
    title: String,
    subtitle: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Row(
        modifier.fillMaxWidth().clickable { onClick() }
            .padding(vertical = 10.dp, horizontal = 4.dp)
            .heightIn(min = 56.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Box(
            Modifier.size(46.dp).clip(CircleShape)
                .background(badgeColor.copy(alpha = 0.18f))
                .border(1.dp, badgeColor.copy(alpha = 0.55f), CircleShape),
            contentAlignment = Alignment.Center
        ) {
            Text(badgeText, color = badgeColor, fontWeight = FontWeight.Bold)
        }
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            Text(
                subtitle, style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Text("›", fontSize = 22.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** Phase 39B: auth hero heading (shield identity is the app icon;
 *  motto only, no decorative character). */
@Composable
fun AuthHero(modifier: Modifier = Modifier) {
    Column(
        modifier.fillMaxWidth().padding(vertical = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Text("SafePhone BD", style = MaterialTheme.typography.headlineMedium,
            fontWeight = FontWeight.Bold)
        Text("DARK IBRAHIM", style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text("WE DEFEND, NOT DESTROY", color = Brand.DeepRedBright,
            fontWeight = FontWeight.ExtraBold)
    }
}
