# Radar Europa

Lokalny dashboard publikacji o cyberbezpieczeństwie. Pobiera publiczne kanały RSS, pozwala filtrować publikacje i zapamiętuje odczytane pozycje w profilu przeglądarki. Zaznacz artykuły w widoku „Publikacje” i kliknij „Przenieś do odczytanych”, aby przenieść całą grupę bez otwierania artykułów. Zaznaczenie działa między stronami listy. Moduł AI może przygotować polskie streszczenie, wniosek dla IT i porównać powiązane teksty. Panel pokazuje osobno wynik modelu i materiały wydawcy.

## Uruchomienie na Windows 11

Potrzebujesz Node.js 24 lub nowszego. Uruchom PowerShell w katalogu aplikacji.

```powershell
npm.cmd run build
npm.cmd run refresh
npm.cmd start
```

Otwórz [Radar lokalny](http://127.0.0.1:8080/). Polecenie `refresh` pobiera RSS oraz katalog CISA KEV bez używania modelu. Uruchamiaj je ponownie, żeby sprawdzić nowe wpisy. Kod ogranicza pobrania RSS do jednej próby na 15 minut. Dostęp zależy od wydawcy. Jeśli port 8080 jest zajęty, ustaw `RADAR_PORT` w pliku `.env`.

Kopia startuje z pustą lokalną bazą. Publikacje i analizy trafiają do `.radar/radar.sqlite`. Rejestr spraw i wykaz wycieków opierają się na ręcznie sprawdzonych wpisach w `public/przyklady.json`. Możesz uzupełnić ten plik i zbudować aplikację ponownie. Analiza artykułu nie nadaje statusu potwierdzonego incydentu.

## Wybierz własne API

Jeśli masz aplikację z folderu publicznego albo współdzielonego, skopiuj cały katalog do swoich prywatnych Dokumentów przed dodaniem klucza. Plik `.env` utwórz dopiero w prywatnej kopii. Inni użytkownicy komputera mogą odczytać pliki w folderze publicznym.

Skopiuj `.env.example` do `.env`. Ustaw `RADAR_AI_PROVIDER` i wpisz własny klucz przy `RADAR_API_KEY`. Przy standardowych ustawieniach wystarczy wybrać dostawcę i podać klucz.

| Dostawca | `RADAR_AI_PROVIDER` | Model domyślny |
|---|---|---|
| OpenAI | `openai` | `gpt-6-luna` |
| DeepSeek | `deepseek` | `deepseek-v4-pro` |
| Inny dostawca zgodny z Chat Completions | `compatible` | Ustaw `RADAR_AI_MODEL` oraz `RADAR_AI_BASE_URL` |

Dostawca zgodny musi obsługiwać `chat/completions` i odpowiedź JSON. Dla usługi zdalnej ustaw bazowy adres HTTPS API, np. z końcówką `/v1`. Dla lokalnego serwera, np. LM Studio, można użyć `http://127.0.0.1:1234/v1`. Skrypt obsługuje lokalny serwer zgodny także bez klucza. Ustaw nazwę modelu, którą zwraca dostawca. Dla OpenAI model musi obsługiwać Responses API i odpowiedź według schematu.

```powershell
npm.cmd run analyze
```

Analiza uruchamia się wyłącznie tym poleceniem. Możesz wykonać je w drugim terminalu podczas pracy serwera. `RADAR_ANALYSIS_LIMIT` przyjmuje od 1 do 30. Po zmianie treści artykuł można opracować ponownie. Skrypt wypisuje liczbę zapisów i raportowane przez API tokeny. Wysyła do wybranego dostawcy publiczny materiał i wybrane powiązane publikacje.

## Udostępnianie i testy

Udostępniaj katalog źródłowy bez własnego `.env` i bez `.radar/`. Szablon `.env.example` ma puste pole klucza. API jest wywoływane ze skryptu uruchomionego przez operatora. Przeglądarka pobiera wyniki z lokalnego serwera, który nasłuchuje na `127.0.0.1`.

`npm.cmd test` sprawdza bazę SQLite, pobieranie przykładowego RSS i obsługę odpowiedzi dostawców za pomocą atrap. Test nie używa płatnego API.

[Porównanie modeli dla tego zastosowania](POROWNANIE-MODELI.md)
