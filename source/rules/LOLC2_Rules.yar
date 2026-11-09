rule LOLC2_Telegram_BotToken {
  meta: platform = "telegram" cred = "bot_token"
  strings:
    $tok = /[0-9]{6,12}:[A-Za-z0-9_-]{25,48}/ ascii wide
    $api = "api.telegram.org/bot" ascii wide nocase
  condition: $tok
}

rule LOLC2_Telegram_API_Hash {
  meta: platform = "telegram" cred = "api_hash"
  strings:
    $h = /(api_hash|apihash)\s*[=:]\s*"?[0-9a-fA-F]{32}"?/ ascii wide nocase
  condition: $h
}

rule LOLC2_Telegram_API_ID {
  meta: platform = "telegram" cred = "api_id"
  strings:
    $i = /(api_id|app_id|appid)\s*[=:]\s*"?[0-9]{5,10}"?/ ascii wide nocase
  condition: $i
}

rule LOLC2_Telegram_Phone {
  meta: platform = "telegram" cred = "phone"
  strings:
    $p = /\+[1-9][0-9]{7,14}/ ascii wide
  condition: $p
}

rule LOLC2_Discord_Webhook {
  meta: platform = "discord" cred = "webhook"
  strings:
    $wh = /discord(app)?\.com\/api\/(v\d+\/)?webhooks\/[0-9]{17,20}\/[A-Za-z0-9_-]{60,70}/ ascii wide nocase
  condition: $wh
}

rule LOLC2_Discord_BotToken {
  meta: platform = "discord" cred = "bot_token"
  strings:
    $bt = /[MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}/ ascii wide
  condition: $bt
}

rule LOLC2_GitHub_Token {
  meta: platform = "github" cred = "pat"
  strings:
    $classic = /gh[pousr]_[A-Za-z0-9]{36}/ ascii wide
    $fine    = /github_pat_[A-Za-z0-9_]{82}/ ascii wide
  condition: any of them
}
