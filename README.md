# Сертификаты HTTPS для Firefox

Один щелчок по значку включает доверие к локальным корням для HTTPS в текущем профиле, следующий выключает. Для Windows x64 и Firefox 159+. [Установка](package/README.txt)

Распакуйте комплект в постоянную папку и запустите «Запустить Firefox.cmd»: он подключит папку к Firefox и откроет страницу, где загружается расширение. Расширение использует DLL и оригинальные сертификаты прямо из неё. Положите туда дополнительный корневой сертификат в PEM или DER с расширением `.crt`, `.cer`, `.pem` или `.der`. Удаление файла исключает корень при следующем включении. Штатные файлы проверяются по закреплённым SHA-256, дополнительным корням нужны признак CA, самоподпись и право подписи сертификатов, если Key Usage присутствует. Валидный корень, помещённый в эту папку, сможет подтверждать HTTPS для всего профиля. [Чтение сертификатов](native/certificate_files.h)

| Файл | Назначение | Источник |
| --- | --- | --- |
| russian_trusted_root_ca_pem.crt | Корень Минцифры | [Госуслуги](https://gu-st.ru/content/lending/russian_trusted_root_ca_pem.crt) |
| russian_trusted_sub_ca_pem.crt | Промежуточный | [Госуслуги](https://gu-st.ru/content/lending/russian_trusted_sub_ca_pem.crt) |
| russian_trusted_sub_ca_2024_pem.crt | Промежуточный | [Госуслуги](https://gu-st.ru/content/lending/russian_trusted_sub_ca_2024_pem.crt) |
| ecdsa-a1.crt | Корень ТЦИ для КОМПЭЛ | [ТЦИ](https://tcinet.ru/press-centre/articles/7746/) |

`py -3 build.py` собирает XPI, DLL, локальную страницу со ссылками на файлы, манифест и ZIP в `dist`. Ключ `--prepare-folder` подготавливает файлы в указанной существующей папке и создаёт REG для этого пути. Импорт REG выполняет пользователь. В распространяемом ZIP нет путей к компьютеру разработчика. `py -3 tests/current_release.py` проверяет выпуск в отдельном Firefox.

Публичный выпуск требует подписи Mozilla. [Публикация в каталоге](https://extensionworkshop.com/documentation/publish/submitting-an-add-on/)

