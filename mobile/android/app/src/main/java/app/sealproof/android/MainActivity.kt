package app.sealproof.android

import android.content.Intent
import android.os.Bundle
import androidx.fragment.app.FragmentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Api
import androidx.compose.material.icons.outlined.Draw
import androidx.compose.material.icons.outlined.Group
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import app.sealproof.android.i18n.AppLocale
import app.sealproof.android.i18n.stringsFor
import app.sealproof.android.ui.ApiScreen
import app.sealproof.android.ui.EnvelopesScreen
import app.sealproof.android.ui.HomeScreen
import app.sealproof.android.ui.SignScreen
import app.sealproof.android.ui.VerifyScreen
import app.sealproof.android.ui.theme.SealColors
import app.sealproof.android.ui.theme.SealProofTheme

enum class SealTab { HOME, SIGN, VERIFY, ENVELOPES, API }

class MainActivity : FragmentActivity() {
    @OptIn(ExperimentalMaterial3Api::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val deepLinkLogId = extractVerifyLogId(intent)

        setContent {
            var locale by remember { mutableStateOf(AppLocale.EN) }
            var currentTab by remember {
                mutableStateOf(if (deepLinkLogId != null) SealTab.VERIFY else SealTab.HOME)
            }
            val strings = stringsFor(locale)

            SealProofTheme {
                Scaffold(
                    containerColor = SealColors.Base,
                    topBar = {
                        TopAppBar(
                            colors = TopAppBarDefaults.topAppBarColors(
                                containerColor = SealColors.Base,
                                titleContentColor = SealColors.InkPrimary
                            ),
                            title = { Text(strings.brand, fontWeight = FontWeight.SemiBold) },
                            actions = {
                                TextButton(onClick = {
                                    locale = if (locale == AppLocale.EN) AppLocale.BN else AppLocale.EN
                                }) {
                                    Text(locale.toggleLabel, color = SealColors.InkSecondary)
                                }
                            }
                        )
                    },
                    bottomBar = {
                        NavigationBar(containerColor = SealColors.Card) {
                            val itemColors = NavigationBarItemDefaults.colors(
                                selectedIconColor = SealColors.InkPrimary,
                                selectedTextColor = SealColors.InkPrimary,
                                unselectedIconColor = SealColors.InkMuted,
                                unselectedTextColor = SealColors.InkMuted,
                                indicatorColor = SealColors.Subtle
                            )
                            NavigationBarItem(
                                selected = currentTab == SealTab.HOME,
                                onClick = { currentTab = SealTab.HOME },
                                icon = { Icon(Icons.Outlined.Home, contentDescription = strings.tabHome) },
                                label = { Text(strings.tabHome) },
                                colors = itemColors
                            )
                            NavigationBarItem(
                                selected = currentTab == SealTab.SIGN,
                                onClick = { currentTab = SealTab.SIGN },
                                icon = { Icon(Icons.Outlined.Draw, contentDescription = strings.tabSign) },
                                label = { Text(strings.tabSign) },
                                colors = itemColors
                            )
                            NavigationBarItem(
                                selected = currentTab == SealTab.VERIFY,
                                onClick = { currentTab = SealTab.VERIFY },
                                icon = { Icon(Icons.Outlined.VerifiedUser, contentDescription = strings.tabVerify) },
                                label = { Text(strings.tabVerify) },
                                colors = itemColors
                            )
                            NavigationBarItem(
                                selected = currentTab == SealTab.ENVELOPES,
                                onClick = { currentTab = SealTab.ENVELOPES },
                                icon = { Icon(Icons.Outlined.Group, contentDescription = strings.tabEnvelopes) },
                                label = { Text(strings.tabEnvelopes) },
                                colors = itemColors
                            )
                            NavigationBarItem(
                                selected = currentTab == SealTab.API,
                                onClick = { currentTab = SealTab.API },
                                icon = { Icon(Icons.Outlined.Api, contentDescription = strings.tabApi) },
                                label = { Text(strings.tabApi) },
                                colors = itemColors
                            )
                        }
                    }
                ) { padding ->
                    val mod = Modifier.padding(padding)
                    when (currentTab) {
                        SealTab.HOME -> HomeScreen(
                            strings = strings,
                            onGoSign = { currentTab = SealTab.SIGN },
                            onGoVerify = { currentTab = SealTab.VERIFY },
                            modifier = mod
                        )
                        SealTab.SIGN -> SignScreen(strings = strings, modifier = mod)
                        SealTab.VERIFY -> VerifyScreen(
                            strings = strings,
                            initialLogId = deepLinkLogId,
                            modifier = mod
                        )
                        SealTab.ENVELOPES -> EnvelopesScreen(strings = strings, modifier = mod)
                        SealTab.API -> ApiScreen(modifier = mod)
                    }
                }
            }
        }
    }

    private fun extractVerifyLogId(intent: Intent?): String? {
        val data = intent?.data ?: return null
        if (data.host == "sealproof.pages.dev" && data.path?.startsWith("/verify/") == true) {
            return data.lastPathSegment
        }
        return null
    }
}
