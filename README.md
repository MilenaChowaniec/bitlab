# BitLab

## Instalacja

```
pip install -e .
```

## Uruchomienie

```
bitlab # sam shell
py -m bitlab # alternatywnie (np. gdy Scripts nie jest w PATH na Windows)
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
| `crawl [ile] [rundy]` | odpytuje kolejne węzły z rejestru (rekurencyjnie po rundach) |
| `stats` | wyświetla podsumowanie dotyczące rejestru |
| `inv` | pokazuje ostatnie odebrane inventory (`inv/getdata`) |
| `getdata <hash> [typ]` | prosi o pojedynczy obiekt po hashu (`block` domyślnie, można `tx`) |
| `getblocks <hash_locator> [hash_stop]` | prosi o `inv` bloków z zakresu |
| `getheaders <hash_locator> [hash_stop]` | prosi o `headers` z zakresu |
| `message [tekst]` | wysyła diagnostyczny `message` albo pokazuje ostatni odebrany |
| `reject <komenda> <kod> <powod>` | wysyła `reject` albo pokazuje ostatni odebrany |
| `alert [payload_hex] [podpis_hex]` | wysyła `alert` albo pokazuje ostatni odebrany |
| `tx` | pokazuje metadane ostatniej odebranej transakcji |
| `block` | pokazuje metadane ostatniego odebranego bloku |
| `loglevel [poziom]` | pokazuje albo zmienia poziom logów na ekranie (`debug`, `info`, `warning`, `error`) |
| `help` | pomoc |
| `exit` | wyjście |

`[nr]` można pominąć, gdy jest tylko jedno połączenie. Klawisz **TAB** podpowiada nazwy poleceń.

## Testy

```
py -m unittest -v
```
