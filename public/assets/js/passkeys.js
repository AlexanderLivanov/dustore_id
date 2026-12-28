(() => {
    const csrfToken = document.getElementById('csrf-token')?.value || '';
    const messageElement = document.getElementById('passkey-message');
    const listElement = document.getElementById('passkey-list');
    const addButton = document.getElementById('add-passkey');
    const loginButton = document.getElementById('login-passkey');

    const encodeBase64Url = (buffer) => {
        const bytes = new Uint8Array(buffer);
        let binary = '';

        for (const byte of bytes) {
            binary += String.fromCharCode(byte);
        }

        return btoa(binary)
            .replace(/\+/g, '-')
            .replace(/\//g, '_')
            .replace(/=+$/g, '');
    };

    const decodeBase64Url = (value) => {
        const base64 = value
            .replace(/-/g, '+')
            .replace(/_/g, '/');

        const padded = base64 + '='.repeat((4 - base64.length % 4) % 4);
        const binary = atob(padded);
        const bytes = new Uint8Array(binary.length);

        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }

        return bytes.buffer;
    };

    const showMessage = (message, isError = false) => {
        if (!messageElement) return;

        messageElement.textContent = message;
        messageElement.style.color = isError ? '#c62828' : '#237a3b';
    };

    const request = async (url, body = null) => {
        const response = await fetch(url, {
            method: body === null ? 'GET' : 'POST',
            headers: body === null ? {} : {
                'Content-Type': 'application/json'
            },
            credentials: 'same-origin',
            cache: 'no-store',
            body: body === null ? undefined : JSON.stringify({
                ...body,
                csrf_token: csrfToken
            })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || 'Произошла ошибка.');
        }

        return data;
    };

    const serializeCredential = (credential) => {
        const response = {
            clientDataJSON: encodeBase64Url(credential.response.clientDataJSON)
        };

        if (credential.response.attestationObject) {
            response.attestationObject = encodeBase64Url(
                credential.response.attestationObject
            );
        }

        if (credential.response.authenticatorData) {
            response.authenticatorData = encodeBase64Url(
                credential.response.authenticatorData
            );
        }

        if (credential.response.signature) {
            response.signature = encodeBase64Url(
                credential.response.signature
            );
        }

        if (credential.response.userHandle) {
            response.userHandle = encodeBase64Url(
                credential.response.userHandle
            );
        }

        if (credential.response.getTransports) {
            response.transports = credential.response.getTransports();
        }

        return {
            id: credential.id,
            rawId: encodeBase64Url(credential.rawId),
            type: credential.type,
            response,
            clientExtensionResults: credential.getClientExtensionResults()
        };
    };

    const prepareCreationOptions = (options) => {
        options.challenge = decodeBase64Url(options.challenge);
        options.user.id = decodeBase64Url(options.user.id);

        if (options.excludeCredentials) {
            options.excludeCredentials = options.excludeCredentials.map(item => ({
                ...item,
                id: decodeBase64Url(item.id)
            }));
        }

        return options;
    };

    const prepareRequestOptions = (options) => {
        options.challenge = decodeBase64Url(options.challenge);

        if (options.allowCredentials) {
            options.allowCredentials = options.allowCredentials.map(item => ({
                ...item,
                id: decodeBase64Url(item.id)
            }));
        }

        return options;
    };

    const loadPasskeys = async () => {
        if (!listElement) return;

        try {
            const data = await request('/api/passkeys');
            listElement.replaceChildren();

            if (!data.passkeys.length) {
                const empty = document.createElement('p');
                empty.textContent = 'У вас пока нет зарегистрированных Passkey.';
                listElement.appendChild(empty);
                return;
            }

            data.passkeys.forEach(passkey => {
                const item = document.createElement('div');
                const title = document.createElement('strong');
                const details = document.createElement('p');
                const removeButton = document.createElement('button');

                title.textContent = passkey.name || 'Passkey';
                details.textContent = `Добавлен: ${passkey.created_at}`;

                removeButton.type = 'button';
                removeButton.textContent = 'Удалить';

                removeButton.addEventListener('click', async () => {
                    if (!confirm('Удалить этот Passkey?')) return;

                    try {
                        await request('/api/passkeys/delete', {
                            id: passkey.id
                        });

                        showMessage('Passkey удалён.');
                        await loadPasskeys();
                    } catch (error) {
                        showMessage(error.message, true);
                    }
                });

                item.append(title, details, removeButton);
                listElement.appendChild(item);
            });
        } catch (error) {
            showMessage(error.message, true);
        }
    };

    const registerPasskey = async () => {
        if (!window.PublicKeyCredential || !navigator.credentials) {
            showMessage('Этот браузер не поддерживает Passkey.', true);
            return;
        }

        try {
            showMessage('Подготовка регистрации...');

            const data = await request(
                '/api/passkeys/registration/options',
                {}
            );

            const options = prepareCreationOptions(data.options);

            const credential = await navigator.credentials.create({
                publicKey: options
            });

            if (!credential) {
                throw new Error('Регистрация отменена.');
            }

            const name = prompt('Название Passkey:', 'Моё устройство');

            if (name === null) {
                throw new Error('Регистрация отменена.');
            }

            await request('/api/passkeys/registration/verify', {
                credential: serializeCredential(credential),
                name
            });

            showMessage('Passkey успешно добавлен.');
            await loadPasskeys();
        } catch (error) {
            showMessage(error.message || 'Не удалось добавить Passkey.', true);
        }
    };

    const authenticateWithPasskey = async () => {
        if (!window.PublicKeyCredential || !navigator.credentials) {
            showMessage('Этот браузер не поддерживает Passkey.', true);
            return;
        }

        try {
            showMessage('Ожидание подтверждения Passkey...');

            const data = await request(
                '/api/passkeys/authentication/options',
                {}
            );

            const options = prepareRequestOptions(data.options);

            const credential = await navigator.credentials.get({
                publicKey: options
            });

            if (!credential) {
                throw new Error('Вход отменён.');
            }

            const result = await request(
                '/api/passkeys/authentication/verify',
                {
                    credential: serializeCredential(credential)
                }
            );

            window.location.href = result.redirect || '/account';
        } catch (error) {
            showMessage(error.message || 'Не удалось войти по Passkey.', true);
        }
    };

    if (addButton) {
        addButton.addEventListener('click', registerPasskey);
    }

    if (loginButton) {
        loginButton.addEventListener('click', authenticateWithPasskey);
    }

    if (listElement) {
        loadPasskeys();
    }
})();