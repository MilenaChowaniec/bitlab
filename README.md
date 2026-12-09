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
| `inv [nr]` | pokazuje ostatnie odebrane inventory (`inv/getdata`) |
| `inv [nr] <tx\|block> <hash>...` | wysyła `inv`: „mam te bloki/transakcje” |
| `getdata [nr] <hash> [typ]` | prosi o pojedynczy obiekt po hashu (`block` domyślnie, można `tx`) |
| `getblocks [nr] <hash_locator> [hash_stop]` | prosi o `inv` bloków z zakresu |
| `getheaders [nr] <hash_locator> [hash_stop]` | prosi o `headers` z zakresu |
| `message [nr] [tekst]` | wysyła diagnostyczny `message` albo pokazuje ostatni odebrany |
| `reject [nr] <komenda> <kod> <powod>` | wysyła `reject` albo pokazuje ostatni odebrany |
| `alert [nr] [payload_hex] [podpis_hex]` | wysyła `alert` albo pokazuje ostatni odebrany |
| `tx [nr] [hash]` | pobiera najnowszą transakcję ogłoszoną przez węzeł (albo tę o podanym hashu) i pokazuje szczegóły: wejścia, wyjścia z kwotami i adresami (także SegWit) |
| `block [nr] [hash]` | pobiera blok o podanym hashu (bez hasha: ostatni odebrany), pokazuje go i sprawdza poprawność: proof-of-work, Merkle Root, coinbase, waga |
| `findblock [nr] <wysokosc>` | znajduje blok na danej wysokości w łańcuchu (kolejne `getheaders` od najbliższego punktu kontrolnego, ze sprawdzaniem nagłówków), pobiera go i sprawdza |
| `sendtx [nr] [hash\|hex]` | wysyła transakcję (`tx`) z magazynu albo podaną w hex; bez argumentu pokazuje magazyn |
| `sendblock [nr] [hash]` | wysyła blok (`block`) z magazynu; bez argumentu pokazuje magazyn |
| `headers [nr] <hash> [ile]` | wysyła `headers`: do 2000 znanych nagłówków po bloku `<hash>` |
| `loglevel [poziom]` | pokazuje albo zmienia poziom logów na ekranie (`debug`, `info`, `warning`, `error`) |
| `help` | pomoc |
| `exit` | wyjście |

Program sam odpowiada węzłom: na `getdata` wysyła transakcje i bloki z magazynu (wszystko, co przyszło w `tx` i `block`), a o resztę odsyła `notfound`; na `getheaders` odsyła znane nagłówki (`headers`).

`[nr]` można pominąć, gdy jest tylko jedno połączenie. Klawisz **TAB** podpowiada nazwy poleceń.

## Testy

```
py -m unittest -v
```
