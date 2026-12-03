# BitLab

## Instalacja

```
pip install -e .
```

## Uruchomienie

```
bitlab # sam shell
```

## Polecenia

| Polecenie | Co robi |
|---|---|
| `connect <adres> [port]` | łączy się z węzłem (TCP + przywitanie version/verack) |
| `status [nr]` | lista połączeń albo szczegóły jednego węzła |
| `ping [nr]` | wysyła ping i mierzy czas odpowiedzi |
| `disconnect [nr]` | rozłącza z węzłem |
| `seeds` | pyta seedy DNS o adresy węzłów, dopisuje do rejestru węzły wpisane na stałe|
| `getaddr [nr]` | wysyła 'getaddr' do węzła i odbiera 'addr', dopisuje do rejestru poznane węzły |
| `peers [ile]` | wypisuje poznane adresy |
| `crawl [ile]` | łączy się z następnymi węzłami |
| `stats` | wyświetla podsumowanie dotyczące rejestru |
| `loglevel [poziom]` | pokazuje albo zmienia poziom logów na ekranie (`debug`, `info`, `warning`, `error`) |
| `help` | pomoc |
| `exit` | wyjście |

`[nr]` można pominąć, gdy jest tylko jedno połączenie. Klawisz **TAB** podpowiada nazwy poleceń.

## Testy

```
python -m unittest -v
```
