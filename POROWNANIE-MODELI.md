# GPT-6 Luna i DeepSeek V4 Pro w Radarze

## Koszt

Stawki z 18 grudnia 2026 r. w USD za milion tokenów. Użycie istniejącego Radaru obejmowało 31 699 tokenów wejścia i 12 271 wyjścia, łącznie z powtórkami, po których zapisano 30 opracowań.

| Model i taryfa | Wejście bez cache | Odczyt z cache | Wyjście | Ten sam wolumen bez cache | Przeliczenie na 1000 opracowań |
|---|---:|---:|---:|---:|---:|
| GPT‑6 Luna Standard | 0,10 | 0,01 | 0,50 | 0,00931 USD | 0,31 USD |
| DeepSeek V4 Pro poza szczytem | 0,66 | 0,022 | 1,98 | 0,04522 USD | 1,51 USD |
| DeepSeek V4 Pro w szczycie | 1,32 | 0,044 | 3,96 | 0,09044 USD | 3,01 USD |

To szacunki przy tej samej proporcji tokenów i powtórek. Rzeczywiste użycie zależy od tokenizacji, trafień w cache i długości odpowiedzi. Porównanie dotyczy analizy bez dodatkowego rozumowania. W DeepSeek jest ono domyślnie aktywne. Kopia wyłącza je dla profilu DeepSeek. Szczyt według cennika DeepSeek to 01:00–04:00 i 06:00–10:00 UTC od poniedziałku do piątku, z wyłączeniem chińskich świąt. Godzina 08:00 w Polsce wpada w poranny szczyt w dni robocze.

Źródła stawek i parametrów. [OpenAI](https://developers.openai.com/api/docs/pricing) · [DeepSeek](https://api-docs.deepseek.com/quick_start/pricing/) · [Tryb rozumowania DeepSeek](https://api-docs.deepseek.com/guides/thinking_mode/)

## Jakość w tym zadaniu

- **GPT‑6 Luna jest tańszym modelem startowym.** W produkcji zapisał 30 opracowań i 13 porównań. Pierwsze przebiegi wymagały obsługi odrzuconych zapisów i brakujących pól. Format JSON według schematu ułatwia sprawdzanie odpowiedzi, ale sam schemat nie potwierdza faktów.
- **DeepSeek V4 Pro warto ocenić na rozbieżnych źródłach.** Benchmarki ogólne obejmują inne zadania i ustawienia rozumowania. Nie pokazują, czy polskie streszczenia, daty i ocena sprawców będą lepsze dla Radaru. W tym wydaniu DeepSeek zwraca obiekt JSON, a Radar sprawdza jego pola przed zapisem. Dostawca opisuje przypadki pustego JSON. [Porównanie Artificial Analysis](https://artificialanalysis.ai/models/comparisons/gpt-6-luna-vs-deepseek-v4-pro) · [Structured Outputs](https://developers.openai.com/api/docs/guides/structured-outputs) · [DeepSeek JSON Output](https://api-docs.deepseek.com/guides/json_mode/)
- **Brak wspólnej próby jakości.** Nie uruchomiono tej samej partii artykułów na dwóch modelach. Wynik wcześniejszej próby DeepSeek z Juice Shop mierzył inne zadanie.

Do porównania jakości użyj tych samych opisów i powiązanych publikacji. Oceń ślepo poprawność dat, CVE i liczb, rozróżnienie deklaracji sprawcy od potwierdzenia, trafność łączenia publikacji oraz przydatność zaleceń. Policz ważne błędy i koszt na zaakceptowane opracowanie. W miarę możliwości dodaj próbki z niepełnym RSS, komunikatem technicznym i wzajemnie sprzecznymi źródłami.
