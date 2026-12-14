//! Presentation only. Never use the shortened name as a path or selection key.

fn alias(key: &str) -> Option<&'static str> {
    Some(match key {
        "code" | "microsoft.visualstudiocode" => "VS Code",
        "code - insiders" => "VS Code Insiders",
        "microsoft visualstudio services" => "Visual Studio",
        "microsoft terminal server client" => "Windows 远程桌面",
        "microsoft 365 microsoft" => "Microsoft 365",
        "microsoft olk" | "microsoft outlook" | "outlookforwindows" => "Outlook",
        "microsoft copilot" => "Copilot",
        "microsoft onedrive" => "OneDrive",
        "microsoft teams" | "msteams" => "Teams",
        "microsoft onenote" => "OneNote",
        "microsoft edge" => "Edge",
        "microsoft edgewebview" => "Edge WebView",
        "microsoft windows" | "windows 系统组件" => "Windows 系统",
        "windowsstore" => "微软商店",
        "windowscalculator" => "计算器",
        "windowsnotepad" => "记事本",
        "windowsterminal" => "Windows 终端",
        "windowssoundrecorder" => "录音机",
        "whiteboard" => "白板",
        "usoshared" => "Windows 更新",
        "recovery oem" => "厂商恢复工具",
        "tencent wegame" => "WeGame",
        "tencent wemeet" | "wemeet" => "腾讯会议",
        "tencent wechat" | "tencent weixin" | "wechat" | "weixin" => "微信",
        "tencent wxwork" | "wxwork" => "企业微信",
        "tencent qq" | "qqex" | "tencent qqex" | "tencent qqnt" => "QQ",
        "tencent qqmusic" | "qqmusic" => "QQ 音乐",
        "tencent qqlive" | "qqlive" => "腾讯视频",
        "kingsoft office6" | "kingsoft wps office" | "wpsoffice" => "WPS",
        "dingtalk" | "alibaba dingtalk" => "钉钉",
        "bytedance feishu" | "feishu" => "飞书",
        "baidunetdisk" | "baidu baidunetdisk" => "百度网盘",
        "adrive" | "aliyundrive" => "阿里云盘",
        "bilibili" => "哔哩哔哩",
        "netease cloudmusic" | "cloudmusic" => "网易云音乐",
        "foxit software continuous" => "福昕 PDF",
        "mi xiaoaiservice" => "小爱同学",
        "lenovo smartengine" => "联想智能引擎",
        "lenovo devicecenter" => "联想设备中心",
        "lenovo lenovo_zone" => "联想专区",
        "nvidia corporation overlay" => "NVIDIA 游戏叠加层",
        "nvidia corporation app" | "nvidia corporation nvidia app" => "NVIDIA App",
        "nvidia perdriverversion" => "NVIDIA 驱动",
        "intel extreme tuning utility" => "Intel XTU",
        "intel corporation" => "Intel",
        "valve steam" => "Steam",
        "epicgameslauncher" | "epic games epicgameslauncher" => "Epic Games",
        "semiwork repo" => "R.E.P.O.",
        "stm32cube repository" => "STM32Cube",
        "stm32cubeide" => "STM32CubeIDE",
        "codex web" => "Codex",
        "codex electron-builder" => "Codex 安装工具",
        "ai.opencode.desktop" | "opencode" => "OpenCode",
        "@deepseek-ai dsh-desktop" | "dsh-desktop" => "DeepSeek",
        "com.astrbot.desktop.tauri" | "astrbot" => "AstrBot",
        "com.ccswitch.desktop" => "CC Switch",
        "com.imsyy.yt-dlp-gui" => "yt-dlp GUI",
        "io.github.clash-verge-rev.clash-verge-rev" => "Clash Verge Rev",
        "clash-verge-service" => "Clash Verge 服务",
        "sakurafrpservice" => "SakuraFrp",
        "neo4j-desktop" => "Neo4j Desktop",
        "zcode cli" => "ZCode",
        "android" => "Android",
        "tabby" => "Tabby",
        "mozilla firefox" => "Firefox",
        "bravesoftware brave-browser" => "Brave",
        "opera software opera stable" => "Opera",
        "google drivefs" => "Google 云端硬盘",
        "local share" | "未识别应用" => "其他应用",
        _ => return None,
    })
}

fn ide(title: &str) -> Option<&'static str> {
    let name = title.strip_prefix("jetbrains ").or_else(|| title.strip_prefix("google "))
        .unwrap_or(title);
    for (prefix, product) in [
        ("intellijidea", "IntelliJ IDEA"), ("ideaic", "IntelliJ IDEA 社区版"),
        ("pycharmce", "PyCharm 社区版"), ("pycharm", "PyCharm"), ("clion", "CLion"),
        ("webstorm", "WebStorm"), ("phpstorm", "PhpStorm"), ("goland", "GoLand"),
        ("rider", "Rider"), ("datagrip", "DataGrip"), ("rubymine", "RubyMine"),
        ("rustrover", "RustRover"), ("androidstudio", "Android Studio"),
    ] {
        if name.strip_prefix(prefix).is_some_and(|v| v.bytes().all(|b| b.is_ascii_digit() || b == b'.')) {
            return Some(product);
        }
    }
    None
}

fn internal(word: &str) -> bool {
    matches!(word, "gpupersistentcache" | "partitions" | "webview2" | "ebwebview" |
        "htmlcache" | "webviewcache" | "cacheddata" | "browsercache" | "cache_data" |
        "temp" | "tmp" | "var" | "localstate" | "user-data" | "cef_cache" | "cef" |
        "crashpad" | "renderer" | "appdata" | "default" | "webcache" | "userdata")
        || word.starts_with(".jxbrowser-") || word.starts_with("webcache_")
        || (word.len() >= 12 && word.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
        || (word.contains('.') && word.trim_start_matches('v').bytes()
            .all(|b| b.is_ascii_digit() || b == b'.'))
}

fn product(word: &str) -> &str {
    let word = word.trim_start_matches('.');
    let fields: Vec<_> = word.split('.').collect();
    let bundle_suffix = matches!(fields.last().unwrap().to_ascii_lowercase().as_str(),
        "desktop" | "tauri" | "windows" | "win32" | "electron" | "app" | "client");
    if fields.len() >= 3 && (bundle_suffix || matches!(fields[0].to_ascii_lowercase().as_str(),
        "com" | "io" | "ai" | "org" | "net" | "dev" | "app" | "cn" | "me" | "co" |
        "de" | "im" | "tech" | "cloud" | "xyz" | "software" | "tools" | "us" | "tv")) {
        for &field in fields[1..].iter().rev() {
            if field.chars().any(char::is_alphabetic) && !matches!(field.to_ascii_lowercase().as_str(),
                "desktop" | "tauri" | "app" | "windows" | "win32" | "win" | "client" |
                "electron" | "stable" | "release" | "x64" | "exe") {
                return field;
            }
        }
    }
    word
}

// A Windows package full name has a version, architecture, resource and publisher.
// The publisher has already been separated by the caller.
pub fn package_base(stem: &str) -> &str {
    let mut fields = stem.split('_');
    let (Some(name), Some(version), Some(arch), Some(_), None) =
        (fields.next(), fields.next(), fields.next(), fields.next(), fields.next())
        else { return stem; };
    if !name.is_empty() && version.split('.').count() == 4
        && version.split('.').all(|v| v.parse::<u16>().is_ok())
        && matches!(arch.to_ascii_lowercase().as_str(), "x86" | "x64" | "arm" | "arm64" | "neutral") {
        name
    } else { stem }
}

pub fn compact(display: &str) -> String {
    let (app, account) = display.find("（账号尾号 ").map_or((display, ""), |i| display.split_at(i));
    let mut words = app.split_whitespace().collect::<Vec<_>>();
    while words.len() > 1 && internal(&words.last().unwrap().to_ascii_lowercase()) {
        words.pop();
    }
    if words.len() > 1 && words[0].eq_ignore_ascii_case("flutter_webview_windows") {
        words.remove(0);
    }
    let key = words.join(" ").trim_start_matches('.').to_ascii_lowercase();
    let mut result = if let Some(alias) = alias(&key).or_else(|| ide(&key)) {
        alias.to_owned()
    } else {
        if words.len() > 1 && words[0].starts_with('@') { words.remove(0); }
        let mut labels = Vec::<&str>::new();
        for word in words {
            let label = product(word);
            if label.is_empty() || internal(&label.to_ascii_lowercase()) ||
                (!label.chars().any(char::is_alphabetic) &&
                    (labels.is_empty() || label.len() > 4 || !label.bytes().all(|b| b.is_ascii_digit()))) ||
                labels.iter().any(|s| s.eq_ignore_ascii_case(label)) { continue; }
            labels.push(label);
        }
        labels.join(" ")
    };
    if result.is_empty() { result = "其他应用".into(); }
    if result.chars().count() > 24 {
        result = result.chars().take(21).collect();
        result.push('…');
    }
    result.push_str(account);
    result
}
