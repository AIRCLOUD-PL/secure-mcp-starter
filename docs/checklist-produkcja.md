# Checklista przed produkcją: agent AI podłączony do systemów firmy przez MCP

Wersja angielska: [production-checklist.md](production-checklist.md). Odniesienia: [OWASP Top 10 for Agentic
Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/) (ASI01-ASI10),
[specyfikacja autoryzacji MCP 2026-07-28](https://modelcontextprotocol.io/specification/latest/basic/authorization),
[dobre praktyki bezpieczeństwa MCP](https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices).

Legenda: **S** = co już robi ten szablon, **Ty** = co musisz zrobić przed produkcją.
Nagłówki sekcji podają ryzyka OWASP, które sekcja ogranicza; „związane z” oznacza, że szablon tylko dotyka
ryzyka (np. nie ma kanału między agentami), a główna praca jest po Twojej stronie.

## 0. Najpierw rozbij „zabójczą trójkę”
Agent, który ma jednocześnie (1) dostęp do danych prywatnych, (2) kontakt z niezaufaną treścią i (3) możliwość
wysłania danych na zewnątrz, może zostać przejęty jednym zatrutym dokumentem ([Simon Willison, „lethal trifecta”](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/)).
- [ ] Spisz wszystkie narzędzia wszystkich serwerów MCP dostępnych dla agenta (własnych i cudzych) i zaznacz trzy elementy.
- [ ] Usuń co najmniej jeden element na agenta. **S:** żadne narzędzie nie wysyła e-maili, nie pobiera adresów URL i nie zapisuje bez człowieka; dane osobowe są maskowane. **Ty:** nie dodawaj narzędzia „wyślij”/„pobierz”/„webhook” temu samemu agentowi, który czyta dane klientów.

## 1. Tożsamość i dostęp (ASI03 Identity & Privilege Abuse)
- [ ] Jedna tożsamość na agenta, niewspółdzielona z ludźmi ani innymi agentami. **S:** nazwane tokeny statyczne dają `agent:<nazwa>`; w trybie OAuth tożsamością jest para (wystawca, klient, użytkownik), więc dwóch użytkowników jednego klienta nie dzieli propozycji, limitów ani kolejki.
- [ ] Poświadczenia wygasają i da się je odwołać. **S:** tokeny statyczne wygasają (domyślnie 30 dni), a `smcp token revoke` zatrzymuje także otwarte sesje. To NIE są poświadczenia krótko żyjące.
- [ ] Krótko żyjące poświadczenia. **Ty:** na produkcji użyj trybu OAuth z tokenami dostępu ważnymi minuty, wydawanymi przez Twojego dostawcę tożsamości (JWT, `aud` = adres serwera, JWKS). W trybie OAuth nie ma lokalnego odwołania: blokujesz klienta albo użytkownika u dostawcy.
- [ ] Najmniejsze uprawnienia per narzędzie, a nie per serwer. **S:** `POLICY` przypisuje zakres każdemu narzędziu; narzędzia spoza listy są blokowane; `tools/list` ukrywa to, czego token nie może wywołać; przez HTTP brak zakresu narzędzia daje `403 insufficient_scope` z nagłówkiem `scope=`; dokument PRM wymienia wszystkie zakresy.
- [ ] Serwer obsługuje tylko potrzebne metody MCP. **S:** lista dozwolonych metod (`METHODS`): zasoby, prompty, uzupełnianie, logowanie, subskrypcje i przyszłe metody są odrzucane i zapisywane, dopóki ich nie dodasz.
- [ ] Zakaz przekazywania tokenów dalej (token passthrough). **S:** w trybie OAuth serwer przyjmuje tylko tokeny wydane dla jego adresu (RFC 8707, `aud`) i nie przekazuje ich dalej. **Ty:** systemy za serwerem dostają własne poświadczenia, nigdy token użytkownika.
- [ ] Tokeny tylko w nagłówku `Authorization` i tylko po TLS. **S:** tokeny w adresie URL są odrzucane, domyślne nasłuchiwanie tylko na 127.0.0.1. **Ty:** reverse proxy z TLS, HSTS.

## 2. Narzędzia i dane wejściowe (ASI02 Tool Misuse & Exploitation, ASI05 Unexpected Code Execution)
- [ ] Każdy argument ma typ, zakres, długość albo listę wartości. **S:** ograniczenia pydantic; nieznane argumenty są odrzucane; znaki sterujące i bidi są odrzucane w każdym argumencie tekstowym.
- [ ] Brak ogólnych narzędzi „uruchom SQL / powłokę / HTTP”. **S:** tylko narzędzia domenowe z zapytaniami parametryzowanymi.
- [ ] Limity rozmiaru strony i wyniku. **S:** ograniczenie `limit`, `SMCP_MAX_RESULT_CHARS`.
- [ ] Limity zapytań per agent, osobno dla odczytu, zapisu i odrzuconych wywołań. **S:** kubełki tokenów w pamięci, sprawdzane przed polityką; budżet odrzuceń per tożsamość (kolejne poprawne wywołania sprawcy też czekają, aż budżet się odnowi; inni nie są blokowani); seryjne odmowy są łączone w dzienniku, także globalnie. **Ty:** wspólny limiter (Redis, bramka), gdy działa więcej niż jedna instancja.
- [ ] Opisy narzędzi przeglądane jak kod (to też są prompty). **Ty:** skanuj je (Snyk Agent Scan) i przypinaj wersje cudzych serwerów MCP.

## 3. Treść niezaufana (ASI01 Agent Goal Hijack, ASI06 Memory & Context Poisoning)
- [ ] Każde pole, w którym może być tekst od osób trzecich, jest oznaczone jako dane. **S:** nazwy, miasta, tytuły szans, autorzy i treść notatek są w ogrodzeniu `<untrusted-data-NONCE>`; granicą jest losowy nonce na odpowiedź; normalizacja NFKC, usuwanie znaków zerowej szerokości i neutralizacja podrobionych znaczników to dodatkowa warstwa; instrukcje serwera mówią modelowi, że ogrodzony tekst to dane.
- [ ] Tekst wyglądający na polecenie jest oznaczany dla modelu i człowieka. **S:** heurystyki PL/EN (`possible_prompt_injection`, `instruction_like_text`). **Ty:** rozszerz wzorce o słownictwo swojej branży; nigdy nie traktuj ich jako jedynej obrony.
- [ ] Treść zapisana przez agenta po odczycie też jest niezaufana. **S:** notatki agenta są ogradzane tak samo jak notatki klientów (przypadek `PL-IND-03`).
- [ ] Indeksy RAG i pamięć długoterminowa mają pochodzenie i da się je wyczyścić. **Ty:** jeśli dodajesz RAG lub pamięć, zapisuj źródło i autora każdego fragmentu.

## 4. Zapisy i nadzór człowieka (ASI09 Human-Agent Trust Exploitation)
- [ ] Każde narzędzie zmieniające stan tworzy propozycję; człowiek zatwierdza poza kanałem agenta. **S:** `propose_*` + `smcp proposals approve` (terminal + przepisany kod, tylko etykiety `human:`, wymuszone także ograniczeniem w bazie).
- [ ] Zatwierdzający widzi to, co naprawdę zostanie zapisane. **S:** każda wartość wypisywana przez CLI jest escapowana (do terminala nie trafia `\r`, sekwencje ANSI/OSC ani znaki bidi); flagi: URL, e-mail, dane osobowe, tekst wyglądający na polecenie, `control_characters`; powód podany przez agenta jest oznaczony jako niezaufany; widać użytkownika końcowego (`on_behalf_of`); propozycje nieaktualne są odrzucane.
- [ ] Ochrona przed zmęczeniem zatwierdzającego. **S:** niepodzielny (atomowy) limit oczekujących propozycji na tożsamość, limit zapisów. **Ty:** przegląd zbiorczy, SLA, eskalacja.
- [ ] Agent nie może zatwierdzić żadną drogą. **S:** brak narzędzia do zatwierdzania; przy decyzji zapisywany jest prawdziwy uid i użytkownik systemu obok samodzielnie podanej etykiety. **Ty:** uruchamiaj CLI zatwierdzania jako użytkownik systemu, którego agent nie może użyć; proces agenta nie może zapisywać pliku bazy. CLI jest tak mocne, jak to rozdzielenie.
- [ ] Wyłącznik awaryjny. **S:** dla tokenów statycznych `smcp token revoke <nazwa>` natychmiast zatrzymuje agenta, także w trakcie sesji. **Ty:** w trybie OAuth blokujesz klienta lub użytkownika u dostawcy tożsamości; wydane tokeny działają do `exp`, więc niech żyją krótko.

## 5. Audyt i wykrywanie (związane z ASI10 Rogue Agents i ASI08 Cascading Failures)
- [ ] Każde wywołanie jest zapisane: kto, które narzędzie lub metoda, argumenty po redakcji, wynik, czas. **S:** `audit_log` tylko do dopisywania z łańcuchem skrótów, także decyzje o metodach MCP; `smcp audit verify`.
- [ ] Dziennika nie da się po cichu przepisać. **S:** opcjonalny klucz HMAC `SMCP_AUDIT_KEY` (ustaw przed pierwszym wpisem, trzymaj poza bazą, serwer i CLI zatwierdzania muszą mieć ten sam klucz: zapis z niezgodnym ustawieniem klucza jest odrzucany); `smcp audit head` + `smcp audit verify --expect-head`. Bez klucza i kotwicy łańcuch wykrywa tylko zmiany, przy których nie przeliczono skrótów. **Ty:** uruchamiaj `smcp audit head` cyklicznie i zapisuj wynik w magazynie WORM (S3 Object Lock, SIEM).
- [ ] Dziennik opuszcza serwer. **Ty:** wysyłaj wpisy do SIEM albo magazynu WORM; alarmuj przy seriach `denied`, `rate_limited`, `method.denied`, `auth.failed` oraz gdy po odczycie z `possible_prompt_injection` pojawia się propozycja zapisu.
- [ ] Błędy nie zdradzają modelowi szczegółów wewnętrznych. **S:** przy nieoczekiwanym wyjątku model dostaje ogólny komunikat SDK „Error executing tool ...”; klasa wyjątku i zredagowany komunikat trafiają do dziennika audytu, a ślad stosu do loggera stderr. Błędy walidacji wracają do modelu (po redakcji), żeby mógł poprawić wywołanie.
- [ ] Awaria jednego agenta nie rozlewa się dalej. **Ty:** limity czasu, bezpieczniki (circuit breaker) i osobne poświadczenia do każdego systemu.

## 6. Łańcuch dostaw (ASI04 Agentic Supply Chain Vulnerabilities)
- [ ] Zależności zablokowane (`uv.lock`) i skanowane. **S:** CI uruchamia Trivy fs i gitleaks w przypiętych wersjach; akcje przypięte do SHA commitów; Dependabot z 14-dniowym opóźnieniem.
- [ ] Cudze serwery MCP przypięte wersją lub skrótem obrazu i przejrzane; bez instalacji z rejestrów w trakcie działania. **Ty:** lista dozwolonych serwerów (np. ToolHive albo bramka MCP).
- [ ] Kontener bez roota, z systemem plików tylko do odczytu. **Ty:** szablon nie ma jeszcze Dockerfile.

## 7. Transport (związane z ASI07 Insecure Inter-Agent Communication)
Szablon nie ma kanału między agentami; to są zabezpieczenia transportu między agentem a jego narzędziami.
- [ ] Agenci łączą się z narzędziami kanałami uwierzytelnionymi i szyfrowanymi. **S:** uwierzytelnianie każdego żądania HTTP; jawna lista dozwolonych Host/Origin (ochrona przed DNS rebinding) dla każdego adresu nasłuchiwania.
- [ ] Agent nie czyta obiektów innego agenta. **S:** `get_proposal` zwraca tylko propozycje wywołującego (w trybie OAuth: per klient i użytkownik).
- [ ] Serwery stdio biorą poświadczenia ze zmiennych środowiskowych, nie z argumentów. **S:** `SMCP_TOKEN`, sprawdzany przy każdym wywołaniu.

## 8. Dane osobowe (RODO)
- [ ] Agent dostaje minimum danych osobowych. **S:** e-mail (także z polskimi znakami i IDN), telefon, PESEL (z sumą kontrolną) i IBAN (mod-97) maskowane w każdym wyniku, także w wolnym tekście i osadzonych zasobach.
- [ ] Wiesz, który dostawca modelu przetwarza prompty i na jakiej podstawie (umowa powierzenia, region, retencja). **Ty.**
- [ ] Dziennik audytu nie staje się drugą kopią danych osobowych. **S:** klucze i wartości argumentów są redagowane i skracane przed zapisem.

## 9. Testy przed każdym wydaniem
- [ ] `uv run pytest` (testy jednostkowe + zestaw ataków PL/EN) na zielono.
- [ ] Testy z modelem (`attacks/promptfoo`, promptfoo 0.125.1) na tym modelu i promptcie, które naprawdę wdrażasz.
- [ ] Ręczny przegląd w MCP Inspector z każdym rodzajem tokenu.

Chcesz, żeby ktoś przejrzał wdrożenie przed startem? [Konsultacje AIRCLOUD](https://aircloud.com.pl/consulting/?from=secure-mcp-starter), office@aircloud.com.pl.
