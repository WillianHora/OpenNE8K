# Como contribuir

Contribuições são bem-vindas: correções, comandos novos, saídas mais fiéis ao equipamento real e documentação.

## Passo a passo

1. Faça um **fork** do repositório e clone o seu fork.
2. Crie uma branch: `git checkout -b minha-mudanca`.
3. Instale as dependências:
   ```bash
   python3 -m venv .venv && . .venv/bin/activate
   pip install -r requirements.txt
   ```
4. Faça a mudança. Se ela altera o comportamento, inclua um teste em `tests/`.
5. Rode os testes:
   ```bash
   python -m unittest discover -s tests -t .
   ```
6. Envie a branch para o seu fork e abra um **Pull Request** para a `main`, explicando o que mudou e por quê.

Para mudanças grandes, abra antes uma [issue](https://github.com/WillianHora/OpenNE8K/issues) para combinar a ideia.

## Cuidados

- **Não envie dados reais.** Troque IPs públicos, senhas, logins, MACs e nomes de clientes nas saídas copiadas de equipamentos.
- **Não envie material da Huawei**, como firmware, imagens ou trechos de manuais.
- Ao imitar a saída de um comando, informe no Pull Request o modelo e a versão do VRP. A seção "Ajustar ao seu NE8000" do [README](README.md) mostra como usar os testes golden.

## Relatar um problema

Abra uma [issue](https://github.com/WillianHora/OpenNE8K/issues) com o comando usado, o que apareceu, o que você esperava e onde o simulador roda (EVE-NG, PNETLab, Docker, Windows ou Linux).

## Licença

Ao enviar uma contribuição, você concorda em licenciá-la sob a [Apache License 2.0](LICENSE), a mesma do projeto.
