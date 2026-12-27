use std::{
    collections::HashMap,
    sync::{OnceLock, RwLock},
};

use crate::{FlowMetadata, TargetAddress};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplicationDefinition {
    pub id: u64,
    pub human_id: String,
    pub name: String,
    pub application_type: Option<String>,
    pub application_type_description: Option<String>,
    pub hostnames: Vec<String>,
    pub support_domains: Vec<String>,
    pub port_protocols: Vec<String>,
    pub ip_subnets: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplicationIcon {
    pub slug: String,
    pub human_id: String,
    pub name: String,
    pub source_url: String,
    pub bytes: usize,
}

static APPLICATION_HOSTS: OnceLock<RwLock<HashMap<String, String>>> = OnceLock::new();
static APPLICATION_ICONS: OnceLock<RwLock<HashMap<String, String>>> = OnceLock::new();

pub fn install_application_catalog(
    definitions: &[ApplicationDefinition],
    icons: &[ApplicationIcon],
) {
    let mut hosts = HashMap::new();
    for application in definitions {
        for hostname in &application.hostnames {
            hosts.insert(hostname.to_ascii_lowercase(), application.name.clone());
        }
    }
    let icons = icons
        .iter()
        .map(|icon| (icon.slug.clone(), icon.slug.clone()))
        .collect::<HashMap<_, _>>();
    *APPLICATION_HOSTS
        .get_or_init(|| RwLock::new(HashMap::new()))
        .write()
        .unwrap_or_else(|error| error.into_inner()) = hosts;
    *APPLICATION_ICONS
        .get_or_init(|| RwLock::new(HashMap::new()))
        .write()
        .unwrap_or_else(|error| error.into_inner()) = icons;
}

pub fn application_icon_slug(name: &str) -> Option<String> {
    let slug = slugify(name);
    APPLICATION_ICONS
        .get_or_init(|| RwLock::new(HashMap::new()))
        .read()
        .ok()?
        .get(&slug)
        .cloned()
}

fn catalog_application(host: &str) -> Option<String> {
    let applications = APPLICATION_HOSTS
        .get_or_init(|| RwLock::new(HashMap::new()))
        .read()
        .ok()?;
    let mut candidate = host;
    loop {
        if let Some(application) = applications.get(candidate) {
            return Some(application.clone());
        }
        let (_, suffix) = candidate.split_once('.')?;
        candidate = suffix;
    }
}

pub fn domain_application(host: &str) -> Option<String> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(application) = catalog_application(&host) {
        return Some(application);
    }
    let patterns: &[(&[&str], &str)] = &[
        (&["youtube.com", "googlevideo.com", "ytimg.com"], "YouTube"),
        (&["netflix.com", "nflxvideo.net", "nflximg.net"], "Netflix"),
        (&["googleapis.com", "gstatic.com"], "Google APIs (SSL)"),
        (&["apple-dns.net", "icloud.com"], "iCloud"),
        (&["facebook.com", "fbcdn.net", "fb.com"], "Facebook"),
        (&["instagram.com", "cdninstagram.com"], "Instagram"),
        (&["tiktok.com", "tiktokcdn.com", "tiktokv.com"], "TikTok"),
        (&["whatsapp.com", "whatsapp.net"], "WhatsApp"),
        (
            &[
                "discord.com",
                "discord.gg",
                "discordapp.com",
                "discordapp.net",
            ],
            "Discord",
        ),
        (
            &["github.com", "githubusercontent.com", "githubassets.com"],
            "GitHub",
        ),
        (&["gitlab.com"], "GitLab"),
        (
            &[
                "windows.net",
                "office.com",
                "office365.com",
                "microsoftonline.com",
            ],
            "Microsoft Office",
        ),
        (
            &[
                "windowsupdate.com",
                "update.microsoft.com",
                "download.microsoft.com",
            ],
            "Windows Update",
        ),
        (&["amazon.com", "amazonaws.com"], "Amazon"),
        (&["cloudfront.net"], "Amazon CloudFront"),
        (&["amazonvideo.com", "primevideo.com"], "Amazon Video"),
        (&["appletv.apple.com", "tv.apple.com"], "Apple TV+"),
        (&["plex.tv", "plex.direct"], "Plex.tv"),
        (&["hulu.com"], "Hulu"),
        (
            &["steampowered.com", "steamcontent.com", "steamstatic.com"],
            "Valve Steam",
        ),
        (
            &[
                "cloudflare.com",
                "cloudflareaccess.com",
                "cloudflareclient.com",
            ],
            "Cloudflare",
        ),
        (&["one.one.one.one", "1.1.1.1", "1.0.0.1"], "Cloudflare DNS"),
        (&["speedtest.net", "ookla.com"], "Speedtest.net"),
        (&["spotify.com", "scdn.co"], "Spotify"),
        (&["reddit.com", "redditmedia.com"], "Reddit"),
        (&["x.com", "twitter.com", "twimg.com"], "X"),
        (&["linkedin.com", "licdn.com"], "LinkedIn"),
        (&["zoho.com"], "Zoho"),
        (&["sharepoint.com", "sharepointonline.com"], "SharePoint"),
        (&["gmail.com", "mail.google.com"], "Gmail"),
        (&["outlook.com", "outlook.office.com"], "Outlook.com"),
        (&["wikipedia.org", "wikimedia.org"], "Wikipedia"),
        (&["wordpress.com", "wordpress.org"], "WordPress"),
        (&["dropbox.com", "dropboxusercontent.com"], "Dropbox"),
        (&["ebay.com", "ebaystatic.com"], "eBay"),
        (
            &["aliexpress.com", "alibaba.com", "alicdn.com"],
            "AliExpress",
        ),
        (&["temu.com"], "Temu"),
        (&["bbc.com", "bbci.co.uk"], "BBC"),
        (&["itv.com"], "ITV"),
        (&["nfl.com"], "NFL"),
        (&["espn.com"], "ESPN"),
        (&["uber.com"], "Uber"),
        (&["yahoo.com"], "Yahoo"),
        (&["bing.com"], "Bing.com"),
        (&["duckduckgo.com"], "DuckDuckGo"),
        (&["proxmox.com"], "Proxmox"),
        (&["home-assistant.io"], "Home Assistant"),
        (&["eufy.com"], "Eufy"),
        (&["letsencrypt.org"], "Let's Encrypt"),
        (&["giphy.com"], "Giphy"),
        (&["tenor.com"], "Tenor"),
        (&["tumblr.com"], "Tumblr"),
        (&["pinterest.com", "pinimg.com"], "Pinterest"),
        (&["snapchat.com"], "Snapchat"),
        (&["skype.com"], "Skype"),
        (&["zoom.us", "zoom.com"], "Zoom"),
        (
            &["microsoftteams.com", "teams.microsoft.com"],
            "Microsoft Teams",
        ),
        (&["google-analytics.com"], "Google Analytics"),
        (&["google drive", "drive.google.com"], "Google Drive"),
        (&["docs.google.com"], "Google Docs"),
        (&["play.google.com"], "Google Play"),
        (&["googleauthenticator.com"], "Google Authenticator"),
        (&["zendesk.com"], "Zendesk"),
        (&["adobe.com"], "Adobe.com"),
        (&["waze.com"], "Waze"),
        (&["weather.com"], "Weather Channel"),
        (&["warnerbros.com", "warner.com"], "Warner/Turner"),
    ];
    patterns
        .iter()
        .chain(EXTENDED_APPLICATIONS.iter())
        .find_map(|(domains, application)| {
            domains
                .iter()
                .any(|domain| host_matches(&host, domain))
                .then(|| application.to_string())
        })
}

pub fn inspect_initial_payload(metadata: &mut FlowMetadata, payload: &[u8]) -> bool {
    if let Some(host) = tls_sni(payload) {
        metadata.tls_sni = Some(host.clone());
        if metadata.application.is_none() {
            metadata.application =
                Some(domain_application(&host).unwrap_or_else(|| "SSL/TLS".to_owned()));
        }
        return true;
    }
    if let Some(host) = http_host(payload) {
        if metadata.application.is_none() {
            metadata.application =
                Some(domain_application(&host).unwrap_or_else(|| "HTTP".to_owned()));
        }
        if matches!(metadata.target, TargetAddress::Ip(_)) {
            metadata.target = TargetAddress::Domain {
                host,
                port: metadata.target.port(),
            };
        }
        return true;
    }
    if payload.starts_with(b"SSH-") {
        metadata
            .application
            .get_or_insert_with(|| "Secure Shell (SSH)".to_owned());
        return true;
    }
    if payload.starts_with(b"\x13BitTorrent protocol") || payload.starts_with(b"d1:") {
        metadata
            .application
            .get_or_insert_with(|| "BitTorrent Series".to_owned());
        return true;
    }
    if payload.len() > 5 && payload[0] == 0x16 {
        metadata
            .application
            .get_or_insert_with(|| "SSL/TLS".to_owned());
        return true;
    }
    if payload.len() > 5 && payload[0] & 0xc0 == 0xc0 {
        metadata
            .application
            .get_or_insert_with(|| "QUIC".to_owned());
        return true;
    }
    false
}

fn slugify(value: &str) -> String {
    let mut output = String::new();
    let mut separator = false;
    for character in value.chars() {
        if character.is_ascii_alphanumeric() {
            output.push(character.to_ascii_lowercase());
            separator = false;
        } else if !separator && !output.is_empty() {
            output.push('-');
            separator = true;
        }
    }
    output.trim_end_matches('-').to_owned()
}

fn host_matches(host: &str, domain: &str) -> bool {
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn http_host(payload: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(payload).ok()?;
    if !text.starts_with("GET ")
        && !text.starts_with("POST ")
        && !text.starts_with("HEAD ")
        && !text.starts_with("PUT ")
        && !text.starts_with("DELETE ")
        && !text.starts_with("OPTIONS ")
        && !text.starts_with("CONNECT ")
    {
        return None;
    }
    text.split("\r\n")
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("host")
                .then(|| value.trim().to_owned())
        })
        .filter(|host| !host.is_empty())
}

fn tls_sni(payload: &[u8]) -> Option<String> {
    if payload.len() < 5 || payload[0] != 0x16 || payload[1] != 0x03 {
        return None;
    }
    let record_end = 5 + usize::from(u16::from_be_bytes([payload[3], payload[4]]));
    if payload.len() < record_end || payload.get(5) != Some(&1) {
        return None;
    }
    let mut offset = 5 + 4 + 2 + 32;
    let session_length = usize::from(*payload.get(offset)?);
    offset += 1 + session_length;
    let cipher_length = usize::from(u16::from_be_bytes(
        payload.get(offset..offset + 2)?.try_into().ok()?,
    ));
    offset += 2 + cipher_length;
    let compression_length = usize::from(*payload.get(offset)?);
    offset += 1 + compression_length;
    let extensions_length = usize::from(u16::from_be_bytes(
        payload.get(offset..offset + 2)?.try_into().ok()?,
    ));
    offset += 2;
    let extensions_end = offset.checked_add(extensions_length)?;
    if extensions_end > payload.len() {
        return None;
    }
    while offset + 4 <= extensions_end {
        let extension_type = u16::from_be_bytes(payload.get(offset..offset + 2)?.try_into().ok()?);
        let length = usize::from(u16::from_be_bytes(
            payload.get(offset + 2..offset + 4)?.try_into().ok()?,
        ));
        offset += 4;
        let extension_end = offset.checked_add(length)?;
        if extension_end > extensions_end {
            return None;
        }
        if extension_type == 0 {
            let mut cursor = offset + 2;
            let name_type = *payload.get(cursor)?;
            cursor += 1;
            let name_length = usize::from(u16::from_be_bytes(
                payload.get(cursor..cursor + 2)?.try_into().ok()?,
            ));
            cursor += 2;
            if name_type == 0 && cursor + name_length <= extension_end {
                return std::str::from_utf8(payload.get(cursor..cursor + name_length)?)
                    .ok()
                    .map(str::to_owned);
            }
        }
        offset = extension_end;
    }
    None
}

const EXTENDED_APPLICATIONS: &[(&[&str], &str)] = &[
    (&["googlevideo.com", "youtube-nocookie.com"], "YouTube"),
    (&["disneyplus.com", "disney.com"], "Disney+"),
    (&["hbo.com", "hbomax.com", "max.com"], "HBO Max"),
    (&["paramountplus.com", "paramount.com"], "Paramount+"),
    (&["peacocktv.com", "peacock.com"], "Peacock"),
    (&["twitch.tv", "twitchcdn.net"], "Twitch"),
    (&["vimeo.com", "vimeocdn.com"], "Vimeo"),
    (&["dailymotion.com", "dmcdn.net"], "Dailymotion"),
    (&["crunchyroll.com"], "Crunchyroll"),
    (&["dazn.com"], "DAZN"),
    (&["sky.com", "skygo.co.uk", "nowtv.com"], "Sky / NOW TV"),
    (&["channel4.com", "channel4.co.uk"], "Channel 4"),
    (&["channel5.com", "channel5.co.uk"], "Channel 5"),
    (&["bbc.co.uk", "bbciplayer.co.uk"], "BBC iPlayer"),
    (&["itv.com", "itv.co.uk"], "ITV"),
    (&["soundcloud.com", "sndcdn.com"], "SoundCloud"),
    (&["pandora.com"], "Pandora"),
    (&["deezer.com"], "Deezer"),
    (&["tidal.com"], "TIDAL"),
    (&["music.apple.com"], "Apple Music"),
    (
        &["itunes.apple.com", "apps.apple.com", "appstore.com"],
        "iTunes/App Store",
    ),
    (&["imessage.com"], "Apple iMessage"),
    (&["facetime.apple.com"], "Facetime"),
    (&["gamecenter.apple.com"], "GameCenter"),
    (&["icloud.com", "apple-dns.net"], "iCloud"),
    (&["apple.com"], "Apple.com"),
    (&["microsoft.com"], "Microsoft.com"),
    (&["live.com"], "Microsoft Live.com"),
    (
        &["microsoftstore.com", "store.microsoft.com"],
        "Microsoft Store",
    ),
    (
        &["microsoftedge.com", "edge.microsoft.com"],
        "Microsoft Edge",
    ),
    (
        &["windowsdefender.com", "defender.microsoft.com"],
        "Windows Defender (MMPC)",
    ),
    (&["onedrive.com", "onedrive.live.com"], "OneDrive"),
    (&["xbox.com", "xboxlive.com"], "Xbox"),
    (&["playstation.com", "playstation.net"], "PlayStation"),
    (&["nintendo.com", "nintendo.net"], "Nintendo"),
    (&["epicgames.com", "epicgames.dev"], "Epic Games"),
    (&["ea.com", "origin.com"], "EA / Origin"),
    (&["battle.net", "blizzard.com"], "Battle.net / Blizzard"),
    (&["riotgames.com", "leagueoflegends.com"], "Riot Games"),
    (&["roblox.com", "rbxcdn.com"], "Roblox"),
    (&["minecraft.net", "minecraft.com"], "Minecraft"),
    (&["fortnite.com"], "Fortnite"),
    (&["valorant.game"], "Valorant"),
    (&["counter-strike.net", "csgo.com"], "Counter-Strike"),
    (&["dota2.com"], "Dota 2"),
    (&["pubg.com", "pubgmobile.com"], "PUBG"),
    (&["callofduty.com"], "Call of Duty"),
    (&["overwatch.com"], "Overwatch"),
    (
        &["genshinimpact.com", "mihoyo.com", "hoyoverse.com"],
        "Genshin Impact",
    ),
    (&["openai.com", "chatgpt.com"], "ChatGPT"),
    (&["anthropic.com", "claude.ai"], "Claude"),
    (&["perplexity.ai"], "Perplexity"),
    (&["gemini.google.com"], "Google Gemini"),
    (&["copilot.microsoft.com"], "Microsoft Copilot"),
    (&["deepseek.com"], "DeepSeek"),
    (&["grok.com", "x.ai"], "Grok"),
    (&["huggingface.co", "hf.co"], "Hugging Face"),
    (&["openrouter.ai"], "OpenRouter"),
    (&["midjourney.com"], "Midjourney"),
    (&["runwayml.com"], "Runway"),
    (&["stability.ai", "stablediffusion.com"], "Stable Diffusion"),
    (&["google.com"], "Google"),
    (
        &["google.co.uk", "google.co.in", "google.ca", "google.com.au"],
        "Google",
    ),
    (&["drive.google.com"], "Google Drive"),
    (
        &[
            "docs.google.com",
            "slides.google.com",
            "sheets.google.com",
            "forms.google.com",
        ],
        "Google Docs",
    ),
    (&["meet.google.com"], "Google Meet"),
    (&["classroom.google.com"], "Google Classroom"),
    (&["play.google.com"], "Google Play"),
    (&["authenticator.google.com"], "Google Authenticator"),
    (
        &["analytics.google.com", "google-analytics.com"],
        "Google Analytics",
    ),
    (&["googlebot.com"], "Googlebot crawler"),
    (&["googleusercontent.com"], "Google User Content (SSL)"),
    (&["gstatic.com"], "Google Static Content (SSL)"),
    (&["googleapis.com"], "Google APIs (SSL)"),
    (
        &["azure.com", "azure.microsoft.com", "windowsazure.com"],
        "Microsoft Azure",
    ),
    (&["dev.azure.com", "visualstudio.com"], "Azure DevOps"),
    (
        &["cloud.google.com", "googlecloud.com", "gcp.com"],
        "Google Cloud",
    ),
    (&["aws.amazon.com", "amazonwebservices.com"], "Amazon AWS"),
    (&["digitalocean.com"], "DigitalOcean"),
    (&["linode.com"], "Linode"),
    (&["vultr.com"], "Vultr"),
    (&["oraclecloud.com", "oracle.com"], "Oracle Cloud"),
    (&["ibm.com", "ibmcloud.com"], "IBM Cloud"),
    (&["heroku.com"], "Heroku"),
    (&["netlify.com"], "Netlify"),
    (&["vercel.com"], "Vercel"),
    (&["fastly.com", "fastly.net"], "Fastly"),
    (&["akamai.com", "akamai.net", "akamaized.net"], "Akamai"),
    (
        &["workers.dev", "workers.cloudflare.com"],
        "Cloudflare Workers",
    ),
    (&["bitbucket.org"], "Bitbucket"),
    (&["sourceforge.net"], "SourceForge"),
    (&["npmjs.com", "npmjs.org"], "npm"),
    (&["pypi.org", "pythonhosted.org"], "PyPI"),
    (&["docker.com", "docker.io", "dockerhub.com"], "Docker Hub"),
    (&["kubernetes.io", "k8s.io"], "Kubernetes"),
    (&["jenkins.io", "jenkins-ci.org"], "Jenkins"),
    (&["circleci.com"], "CircleCI"),
    (&["travis-ci.org", "travis-ci.com"], "Travis CI"),
    (&["atlassian.com", "atlassian.net"], "Atlassian"),
    (&["jira.com", "jira.atlassian.com"], "Jira"),
    (
        &["confluence.com", "confluence.atlassian.com"],
        "Confluence",
    ),
    (&["trello.com"], "Trello"),
    (&["asana.com"], "Asana"),
    (&["monday.com"], "monday.com"),
    (&["notion.so", "notion.site"], "Notion"),
    (&["slack.com", "slack-edge.com"], "Slack"),
    (&["webex.com", "webex.co.uk"], "Webex"),
    (&["gotomeeting.com", "goto.com"], "GoToMeeting"),
    (&["ringcentral.com"], "RingCentral"),
    (&["box.com", "box.net"], "Box"),
    (&["wetransfer.com"], "WeTransfer"),
    (&["walmart.com"], "Walmart"),
    (&["target.com"], "Target"),
    (&["bestbuy.com"], "Best Buy"),
    (&["newegg.com"], "Newegg"),
    (&["etsy.com"], "Etsy"),
    (&["shopify.com", "myshopify.com"], "Shopify"),
    (&["stripe.com"], "Stripe"),
    (&["paypal.com", "paypalobjects.com"], "PayPal"),
    (&["squareup.com", "square.com"], "Square"),
    (&["adyen.com"], "Adyen"),
    (&["visa.com"], "Visa"),
    (&["mastercard.com"], "Mastercard"),
    (&["alipay.com", "alipayobjects.com"], "Alipay"),
    (&["wechat.com", "weixin.qq.com"], "WeChat"),
    (&["taobao.com", "tmall.com"], "Taobao"),
    (&["lyft.com"], "Lyft"),
    (&["airbnb.com", "airbnb.co.uk"], "Airbnb"),
    (&["booking.com"], "Booking.com"),
    (&["expedia.com", "expedia.co.uk"], "Expedia"),
    (&["tripadvisor.com", "tripadvisor.co.uk"], "Tripadvisor"),
    (&["delta.com"], "Delta"),
    (&["united.com"], "United Airlines"),
    (&["aa.com", "americanairlines.com"], "American Airlines"),
    (&["ba.com", "britishairways.com"], "British Airways"),
    (&["ryanair.com"], "Ryanair"),
    (&["easyjet.com"], "easyJet"),
    (&["ubereats.com", "uber.com"], "Uber Eats"),
    (&["doordash.com"], "DoorDash"),
    (&["grubhub.com"], "Grubhub"),
    (&["deliveroo.com", "deliveroo.co.uk"], "Deliveroo"),
    (&["just-eat.co.uk", "justeat.com"], "Just Eat"),
    (&["giphy.com", "gph.is"], "Giphy"),
    (&["imgur.com", "imgur.io"], "Imgur"),
    (&["flickr.com", "flicker.com"], "Flickr"),
    (&["unsplash.com"], "Unsplash"),
    (&["pexels.com"], "Pexels"),
    (&["pixabay.com"], "Pixabay"),
    (&["shutterstock.com"], "Shutterstock"),
    (&["gettyimages.com"], "Getty Images"),
    (&["istockphoto.com"], "iStock"),
    (&["adobe.stock.com"], "Adobe Stock"),
    (&["canva.com"], "Canva"),
    (&["cnn.com"], "CNN"),
    (&["nytimes.com"], "New York Times"),
    (&["theguardian.com", "guardian.co.uk"], "The Guardian"),
    (&["reuters.com"], "Reuters"),
    (&["bloomberg.com"], "Bloomberg"),
    (&["wsj.com"], "Wall Street Journal"),
    (&["washingtonpost.com"], "Washington Post"),
    (&["skynews.com", "news.sky.com"], "Sky News"),
    (&["foxnews.com"], "Fox News"),
    (&["cnbc.com"], "CNBC"),
    (&["aljazeera.com", "aljazeera.net"], "Al Jazeera"),
    (&["dailymail.co.uk"], "Daily Mail"),
    (&["independent.co.uk"], "The Independent"),
    (&["telegraph.co.uk"], "The Telegraph"),
    (&["coursera.org"], "Coursera"),
    (&["udemy.com"], "Udemy"),
    (&["khanacademy.org"], "Khan Academy"),
    (&["edx.org"], "edX"),
    (&["skillshare.com"], "Skillshare"),
    (&["duolingo.com"], "Duolingo"),
    (&["quizlet.com"], "Quizlet"),
    (&["canvas.instructure.com"], "Canvas"),
    (&["blackboard.com"], "Blackboard"),
    (&["moodle.org", "moodle.com"], "Moodle"),
    (&["coinbase.com"], "Coinbase"),
    (&["binance.com", "binance.org"], "Binance"),
    (&["kraken.com"], "Kraken"),
    (&["robinhood.com"], "Robinhood"),
    (&["etoro.com"], "eToro"),
    (&["revolut.com"], "Revolut"),
    (&["wise.com", "transferwise.com"], "Wise"),
    (&["venmo.com"], "Venmo"),
    (&["cash.app"], "Cash App"),
    (&["zellepay.com"], "Zelle"),
    (&["tradingview.com"], "TradingView"),
    (&["metatrader4.com", "metatrader5.com"], "MetaTrader"),
    (&["fast.com"], "Fast.com"),
    (&["pingdom.com"], "Pingdom"),
    (&["downdetector.com"], "DownDetector"),
    (&["digicert.com"], "DigiCert"),
    (&["sectigo.com"], "Sectigo"),
    (&["zerossl.com"], "ZeroSSL"),
    (&["globalsign.com"], "GlobalSign"),
    (&["entrust.net", "entrust.com"], "Entrust"),
    (&["godaddy.com"], "GoDaddy"),
    (&["namecheap.com"], "Namecheap"),
    (&["domains.google", "domains.google.com"], "Google Domains"),
    (&["route53.amazonaws.com"], "Route 53"),
    (&["dnspod.com", "dnspod.cn"], "DNSPod"),
    (&["quad9.net"], "Quad9"),
    (&["opendns.com"], "OpenDNS"),
    (&["nextdns.io"], "NextDNS"),
    (&["adguard.com"], "AdGuard"),
    (&["pi-hole.net", "pihole.net"], "Pi-hole"),
    (&["mullvad.net"], "Mullvad VPN"),
    (&["nordvpn.com"], "NordVPN"),
    (&["expressvpn.com"], "ExpressVPN"),
    (&["protonvpn.com", "proton.me"], "Proton VPN"),
    (&["surfshark.com"], "Surfshark"),
    (&["privateinternetaccess.com"], "Private Internet Access"),
    (&["cyberghostvpn.com"], "CyberGhost"),
    (&["wireguard.com"], "WireGuard"),
    (&["openvpn.net", "openvpn.com"], "OpenVPN"),
    (&["tailscale.com"], "Tailscale"),
    (&["zerotier.com"], "ZeroTier"),
    (&["warp.dev", "warp.cloudflare.com"], "Cloudflare WARP"),
    (&["fortinet.com", "forticlient.com"], "Fortinet"),
    (&["pulsesecure.net"], "Pulse Secure"),
    (
        &["globalprotect.com", "paloaltonetworks.com"],
        "GlobalProtect",
    ),
    (&["anyconnect.com", "cisco.com"], "Cisco AnyConnect"),
    (&["openconnect.com", "openconnect.org"], "OpenConnect"),
    (&["ring.com"], "Ring"),
    (&["nest.com", "home.nest.com"], "Google Nest"),
    (&["eufylife.com", "eufy.com"], "Eufy"),
    (&["philips-hue.com", "hue.philips.com"], "Philips Hue"),
    (&["tp-link.com", "tplinkwifi.net"], "TP-Link"),
    (&["tapo.com", "tp-link.com"], "Tapo"),
    (&["kasasmart.com", "kasa.com"], "Kasa Smart"),
    (
        &["smartthings.com", "smartthings.samsung.com"],
        "SmartThings",
    ),
    (&["samsung.com", "samsungknox.com"], "Samsung"),
    (&["alexa.amazon.com"], "Amazon Alexa"),
    (&["home.google.com"], "Google Home"),
    (&["homekit.apple.com"], "Apple HomeKit"),
    (&["tuya.com", "tuyausa.com"], "Tuya"),
    (&["sonos.com"], "Sonos"),
    (&["bose.com"], "Bose"),
    (&["logitech.com", "logitech.com.cn"], "Logitech"),
    (&["home-assistant.io", "homeassistant.io"], "Home Assistant"),
    (&["mi.com", "xiaomi.com"], "Xiaomi"),
    (&["aqara.com"], "Aqara"),
    (&["shelly.cloud", "shelly.com"], "Shelly"),
    (&["tado.com"], "tado"),
    (&["ecobee.com"], "ecobee"),
    (&["arlo.com"], "Arlo"),
    (&["wyze.com", "wyzecam.com"], "Wyze"),
    (&["reolink.com"], "Reolink"),
    (&["hikvision.com"], "Hikvision"),
    (&["dahuasecurity.com", "dahuatech.com"], "Dahua"),
    (&["ui.com", "ubnt.com", "unifi.com"], "UniFi"),
    (&["qbittorrent.org", "qbittorrent.com"], "qBittorrent"),
    (&["utorrent.com", "bittorrent.com"], "uTorrent"),
    (&["transmissionbt.com"], "Transmission"),
    (&["deluge-torrent.org"], "Deluge"),
    (&["vuze.com"], "Vuze"),
    (&["bitcomet.com"], "BitComet"),
    (&["fastly.net"], "Fastly"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Protocol;
    use std::net::SocketAddr;

    #[test]
    fn identifies_specific_applications_from_domains() {
        assert_eq!(
            domain_application("www.youtube.com"),
            Some("YouTube".to_owned())
        );
        assert_eq!(
            domain_application("video.nflxvideo.net"),
            Some("Netflix".to_owned())
        );
        assert_eq!(
            domain_application("api.github.com"),
            Some("GitHub".to_owned())
        );
        assert_eq!(
            domain_application("chatgpt.com"),
            Some("ChatGPT".to_owned())
        );
        assert_eq!(
            domain_application("drive.google.com"),
            Some("Google Drive".to_owned())
        );
        assert_eq!(
            domain_application("tv.apple.com"),
            Some("Apple TV+".to_owned())
        );
        assert_eq!(domain_application("not-example.invalid"), None);
    }

    #[test]
    fn uses_installed_application_catalog_and_icons() {
        let definitions = vec![ApplicationDefinition {
            id: 1,
            human_id: "exampleApp".to_owned(),
            name: "Example App".to_owned(),
            application_type: None,
            application_type_description: None,
            hostnames: vec!["example.com".to_owned()],
            support_domains: vec![],
            port_protocols: vec![],
            ip_subnets: vec![],
        }];
        let icons = vec![ApplicationIcon {
            slug: "example-app".to_owned(),
            human_id: "exampleApp".to_owned(),
            name: "Example App".to_owned(),
            source_url: "https://example.com/icon.svg".to_owned(),
            bytes: 100,
        }];
        install_application_catalog(&definitions, &icons);
        assert_eq!(
            domain_application("api.example.com"),
            Some("Example App".to_owned())
        );
        assert_eq!(
            application_icon_slug("Example App"),
            Some("example-app".to_owned())
        );
        install_application_catalog(&[], &[]);
    }

    #[test]
    fn identifies_http_host_and_bittorrent() {
        let client = SocketAddr::from(([192, 168, 50, 10], 50000));
        let target = TargetAddress::Ip(SocketAddr::from(([104, 16, 132, 229], 443)));
        let mut metadata = FlowMetadata::new(Protocol::Tcp, "tun", client, target);
        assert!(inspect_initial_payload(
            &mut metadata,
            b"GET / HTTP/1.1\r\nHost: www.youtube.com\r\n\r\n"
        ));
        assert_eq!(metadata.application.as_deref(), Some("YouTube"));
        metadata.application = None;
        assert!(inspect_initial_payload(
            &mut metadata,
            b"\x13BitTorrent protocol"
        ));
        assert_eq!(metadata.application.as_deref(), Some("BitTorrent Series"));
    }
}
