from ldap3 import Server, Connection, ALL

# --- Настройки подключения ---
DC_IP = '192.168.10.10'
DOMAIN = 'diplom.local'
SEARCH_BASE = 'dc=diplom,dc=local'

# Используем учетную запись обычного пользователя для сбора данных (как при реальной атаке)
USERNAME = 'svc_sql@diplom.local' 
PASSWORD = 'P@ssword123!'  # <-- ЗАМЕНИТЕ НА ПАРОЛЬ ПОЛЬЗОВАТЕЛЯ test

def run_scanner():
    print(f"[*] Подключение к LDAP серверу {DC_IP}...")
    
    try:
        # Настройка сервера и подключение
        server = Server(DC_IP, get_info=ALL)
        conn = Connection(server, user=USERNAME, password=PASSWORD, auto_bind=True)
        print("[+] Успешная авторизация в Active Directory!\n")
        
        # Поиск всех пользователей и получение их атрибутов
        print("[*] Сканирование учетных записей на наличие путей атак (Attack Paths)...")
        conn.search(
            search_base=SEARCH_BASE,
            search_filter='(objectclass=person)',
            attributes=['sAMAccountName', 'userAccountControl']
        )
        
        # Анализ результатов
        for entry in conn.entries:
            username = entry.sAMAccountName.value
            uac = entry.userAccountControl.value
            
            if not uac:
                continue
                
            # Проверка битового флага DONT_REQ_PREAUTH (значение 4194304)
            # Этот флаг означает уязвимость AS-REP Roasting
            if uac & 4194304:
                print(f"[!] КРИТИЧЕСКАЯ УЯЗВИМОСТЬ: {username}")
                print(f"    -> Найден путь атаки: AS-REP Roasting (Не требуется предварительная аутентификация)")
                print(f"    -> Атакующий может запросить хеш пароля этого пользователя без авторизации.\n")
            else:
                print(f"[-] {username} : Безопасно")
                
    except Exception as e:
        print(f"[-] Ошибка подключения: {e}")

if __name__ == '__main__':
    run_scanner()
