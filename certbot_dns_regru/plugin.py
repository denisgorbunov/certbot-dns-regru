from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional, Tuple

import requests
from certbot import errors
from certbot.plugins.dns_common import DNSAuthenticator

logger = logging.getLogger("certbot_dns_regru")


class Authenticator(DNSAuthenticator):
    """DNS Authenticator for REG.RU (DNS-01)"""

    description = "Obtain certificates using a DNS TXT record (REG.RU)."

    @classmethod
    def add_parser_arguments(cls, add):
        super().add_parser_arguments(add)
        add("credentials", help="Path to REG.RU API credentials INI file")
        add("logging", action="store_true", help="Enable detailed logging")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.credentials = None
        self._setup_logging()

    def _setup_logging(self):
        enable_debug = self.conf("logging")
        logger.setLevel(logging.DEBUG if enable_debug else logging.INFO)
        if not logger.hasHandlers():
            fh = logging.FileHandler("plugin_debug.log", mode="w")
            fh.setFormatter(
                logging.Formatter(
                    "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
                )
            )
            logger.addHandler(fh)
            ch = logging.StreamHandler()
            ch.setFormatter(
                logging.Formatter(
                    "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
                )
            )
            logger.addHandler(ch)

    def more_info(self):
        return "This plugin configures DNS TXT records via REG.RU zone API."

    # ---------------- Certbot hooks ----------------

    def _setup_credentials(self):
        # Требуемые поля INI:
        #   api_username = ...
        #   api_password = ...
        # Опционально:
        #   api_url = https://api.reg.ru/api/regru2
        #   lang = ru
        #   io_encoding = utf8
        #   show_input_params = 0
        self.credentials = self._configure_credentials(
            "credentials",
            "REG.RU API credentials INI file",
            {
                "api_username": "API username.",
                "api_password": "API password.",
                # "api_url": "Base URL (default: https://api.reg.ru/api/regru2).",
                # "lang": "Error language (default: ru).",
                # "io_encoding": "I/O encoding (default: utf8).",
                # "show_input_params": "Return input_params in response (0/1, default 0).",
            },
        )
        logger.debug("INI loaded, username=%r", self.credentials.conf("api_username"))

    def _perform(self, domain: str, validation_name: str, validation: str):
        logger.debug(
            "PERFORM: domain=%s, validation_name=%s, token=%s",
            domain,
            validation_name,
            validation,
        )
        base = self._find_base_domain_via_zone_nop(domain)
        if not base:
            raise errors.PluginError(f"REG.RU: DNS zone is not manageable for {domain}")

        sub = self._to_sub(validation_name, base)
        logger.debug("base_domain=%s, subdomain(for TXT)=%r", base, sub)

        self._client().add_txt_record(base, sub, validation)
        logger.info("TXT record created for ACME: %s.%s", sub or "@", base)

    def _cleanup(self, domain: str, validation_name: str, validation: str):
        logger.debug("CLEANUP: domain=%s, validation_name=%s", domain, validation_name)
        base = self._find_base_domain_via_zone_nop(domain)
        if not base:
            logger.warning("zone/nop can't manage %s; skip cleanup", domain)
            return

        sub = self._to_sub(validation_name, base)
        try:
            self._client().delete_txt_record(base, sub, validation)
            logger.info("TXT record removed: %s.%s", sub or "@", base)
        except Exception as e:
            logger.error("Cleanup error: %s", e)

    # ---------------- Helpers ----------------

    def _client(self) -> "_RegRuClient":
        return _RegRuClient(
            username=self.credentials.conf("api_username"),
            password=self.credentials.conf("api_password"),
            base_url=(
                self.credentials.conf("api_url") or "https://api.reg.ru/api/regru2"
            ).rstrip("/"),
            lang=(self.credentials.conf("lang") or "ru"),
            io_encoding=(self.credentials.conf("io_encoding") or "utf8"),
            show_input_params=int(self.credentials.conf("show_input_params") or "0"),
        )

    def _find_base_domain_via_zone_nop(self, fqdn: str) -> Optional[str]:
        """
        Идём слева направо: a.b.c -> b.c -> c.
        Для каждого кандидата вызываем zone/nop; берём первый с result=success.
        """
        parts = fqdn.rstrip(".").split(".")
        client = self._client()
        for i in range(len(parts) - 1):
            cand = ".".join(parts[i:])
            ok, _sid = client.zone_nop_check(cand)
            logger.debug("zone/nop %s -> %s", cand, ok)
            if ok:
                return cand
        return None

    @staticmethod
    def _to_sub(full_name: str, base_domain: str) -> str:
        """Вернуть subdomain без хвоста base_domain; корень зоны -> ''."""
        fn = full_name.rstrip(".")
        bd = base_domain.rstrip(".")
        if fn == bd:
            return ""
        if fn.endswith("." + bd):
            return fn[: -(len(bd) + 1)]
        return fn  # fallback (на всякий случай)


# ---------------- Low-level REG.API client ----------------


class _RegRuClient:
    """
    REG.API 2.0:
      - POST только
      - input_format=json + input_data (username/password/lang/io_encoding/show_input_params + payload)
      - result ∈ {'success','error'} на верхнем уровне; в списках (domains/action_list) отдельные result’ы
    """

    def __init__(
        self,
        username: str,
        password: str,
        base_url: str,
        lang: str = "ru",
        io_encoding: str = "utf8",
        show_input_params: int = 0,
    ):
        self.username = username
        self.password = password
        self.base_url = base_url.rstrip("/")
        self.lang = lang
        self.io_encoding = io_encoding
        self.show_input_params = int(show_input_params)

    @staticmethod
    def _headers():
        return {"Content-Type": "application/x-www-form-urlencoded"}

    def _post_json(
        self, category: str, func: str, payload: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        POST {base}/{category}/{func} с input_format=json + input_data=<json>.
        Валидирует верхний result. Возвращает JSON.
        """
        url = f"{self.base_url}/{category}/{func}"
        input_data = {
            "username": self.username,
            "password": self.password,
            "lang": self.lang,
            "io_encoding": self.io_encoding,
            "show_input_params": self.show_input_params,
            **payload,
        }
        data = {
            "input_format": "json",
            "input_data": json.dumps(input_data, ensure_ascii=False),
        }
        safe_log = {**data, "input_data": "<omitted>"}
        logger.debug("POST %s form=%s", url, safe_log)

        r = requests.post(url, headers=self._headers(), data=data, timeout=30)
        logger.debug("HTTP %s body=%s", r.status_code, r.text[:1200])

        if r.status_code != 200:
            raise RuntimeError(f"HTTP {r.status_code}: {r.text}")
        try:
            j = r.json()
        except Exception as e:
            raise RuntimeError(f"Non-JSON response: {e}; body={r.text[:1200]}")

        if j.get("result") != "success":
            code = j.get("error_code")
            text = j.get("error_text")
            raise RuntimeError(f"REG.RU API error: {code} {text}".strip())

        return j

    # ------------- zone/* -------------

    def zone_nop_check(self, domain_name: str) -> Tuple[bool, Optional[str]]:
        """
        zone/nop — проверка управляемости зоны.
        Возвращает (ok, service_id|None).
        """
        resp = self._post_json(
            "zone", "nop", payload={"domains": [{"dname": domain_name}]}
        )
        try:
            item = resp["answer"]["domains"][0]
        except Exception:
            logger.debug("zone/nop unexpected answer: %s", resp)
            return False, None
        return item.get("result") == "success", item.get("service_id")

    def add_txt_record(self, domain_name: str, subdomain: str, text: str) -> None:
        """
        zone/add_txt — добавить TXT.
        """
        resp = self._post_json(
            "zone",
            "add_txt",
            payload={
                "domains": [{"dname": domain_name}],
                "subdomain": subdomain,  # '' для корня зоны
                "text": text,
            },
        )
        domains = (resp.get("answer") or {}).get("domains", [])
        if not domains or any(d.get("result") != "success" for d in domains):
            raise RuntimeError(f"add_txt failed for {domain_name} {subdomain}")
        logger.info("TXT added: %s.%s -> %s", subdomain or "@", domain_name, text)

    def get_resource_records(self, domain_name: str) -> List[Dict[str, Any]]:
        """
        zone/get_resource_records — вернуть все RR (для отладки/резерва).
        Формат элементов rrs: {subname, rectype, content, prio, state}
        """
        resp = self._post_json(
            "zone",
            "get_resource_records",
            payload={"domains": [{"dname": domain_name}]},
        )
        domains = (resp.get("answer") or {}).get("domains", [])
        if not domains or domains[0].get("result") != "success":
            return []
        return domains[0].get("rrs", []) or []

    def delete_txt_record(
        self, domain_name: str, subdomain: str, text: Optional[str] = None
    ) -> None:
        """
        Удаление TXT через zone/remove_record.
        Обязательные поля: subdomain, record_type.
        Опциональные: content (если не указать — удалятся ВСЕ записи, подпадающие под условия).
        Для ACME безопаснее указывать content=точный validation.
        """

        def _call_remove(sub: str) -> dict:
            payload = {
                "domains": [{"dname": domain_name}],
                "subdomain": sub,  # '' или '@' для корня зоны (см. ретрай ниже)
                "record_type": "TXT",
            }
            if text:
                payload["content"] = text
            return self._post_json("zone", "remove_record", payload=payload)

        # 1) Пытаемся удалить с тем subdomain, который сформирован плагином
        resp = _call_remove(subdomain)

        # Разбираем помодульно (result на верхнем уровне уже success)
        domains = (resp.get("answer") or {}).get("domains", [])
        if domains:
            item = domains[0]
            if item.get("result") == "success":
                logger.info(
                    "TXT removed via remove_record: %s.%s (text filter: %s)",
                    subdomain or "@",
                    domain_name,
                    bool(text),
                )
                return
            # если домен вернул ошибку — соберём её
            code = item.get("error_code")
            errt = item.get("error_text")
        else:
            code = errt = None

        # 2) Фолбэк: некоторые аккаунты требуют '@' для корня зоны
        if (subdomain or "") == "":
            try:
                resp2 = _call_remove("@")
                domains2 = (resp2.get("answer") or {}).get("domains", [])
                if domains2 and domains2[0].get("result") == "success":
                    logger.info(
                        "TXT removed via remove_record with '@': @.%s (text filter: %s)",
                        domain_name,
                        bool(text),
                    )
                    return
                code = domains2[0].get("error_code") if domains2 else code
                errt = domains2[0].get("error_text") if domains2 else errt
            except Exception:
                # пробовали — не вышло, пойдём в общий raise ниже
                pass

        raise RuntimeError(
            f"remove_record failed for {subdomain or '@'}.{domain_name}: {code} {errt}".strip()
        )
