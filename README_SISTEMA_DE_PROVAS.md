# Sistema de Provas (roadmap, item 1: sistema de provas básico)

Seção nova do painel do aluno: **Sistema de Provas** (menu lateral, logo abaixo de "Exercícios / Banco de Questões").
Tudo está no `index.html` (CSS no fim do `<style>`, código JavaScript logo depois do handler de `submit`, no bloco "Sistema de Provas").
O resto do site (incluindo o botão "Simular", o cadastro e o login de demonstração) está como no código original.

## O que existe nesta versão
Do fluxograma (PDF):
- Questão aparece, só de alternativas (A a E).
- Aluno escolhe a alternativa e o **tempo é medido por questão** (e o total).
- Sistema valida: **certo ou errado**, mostrando a correta.
- Decisão pendente do PDF resolvida na reunião: **o aluno escolhe** quando ver o resultado, depois de cada questão ou só no fim.
  Padrão: "Lista de exercícios" mostra a cada questão; "Prova" mostra só no fim. Dá para trocar nas duas.

Da reunião de 04/12:
- Aviso de nível: o aluno informa o ano (1º, 2º ou 3º) e, se a questão for de um ano à frente, aparece
  "Esta questão é de nível do Xº ano. Se você não acertar, tudo bem."
- Respostas dadas dentro do sistema (não em PDF), para poder corrigir e medir o tempo.
- Molde de questão: enunciado, alternativas, alternativa correta e explicação (feedback), com formulário, importação e exportação em JSON.
- Imagem opcional na questão (campo `imagem`).
- Resultado com acertos, erros, em branco, tempo total, tempo médio, revisão questão por questão e "refazer as que errei".

Fica para o **item 5** (banco de dados): dificuldade, incidência do conteúdo, videoaula de feedback e o banco grande de questões.
Os campos `assunto` e `ano` já existem em cada questão para esse item.

## Formato de questão (JSON)
```json
[{
  "materia": "Matemática",
  "assunto": "Probabilidade",
  "ano": 2,
  "enunciado": "Texto da questão.",
  "imagem": "",
  "alternativas": ["A", "B", "C", "D"],
  "correta": "B",
  "explicacao": "Por que a B está certa."
}]
```
`correta` é a letra (ou o índice a partir de 0). De 2 a 5 alternativas. `ano` e `imagem` são opcionais.
Também há o botão "Baixar modelo JSON" dentro do sistema.

## Dados no navegador (localStorage)
`cotilpath.provas.cfg` (preferências), `cotilpath.provas.custom` (questões adicionadas) e `cotilpath.provas.hist`
(últimos 30 resultados, com acerto e tempo por questão, base para o item 2). Não há servidor nem banco de dados.

## Observações
- Há 14 questões de exemplo de Matemática (originais), só para teste. O banco real entra no item 5.
- O cronômetro pausa quando a aba fica oculta, quando o aluno sai da seção e durante as janelas de confirmação.
- Atalhos: teclas A a E escolhem; Enter confirma/avança (modo "cada questão"); setas mudam de questão (modo "no fim").

## Atualização: visual institucional e prova em tela cheia
- **Visual:** o site todo segue o estilo do site do COTIL/Unicamp: faixa superior com A−/A+ e Contraste, cabeçalho branco, verde institucional, cartões planos, "Acesso rápido" na página inicial e rodapé em verde escuro. As cores ficam nas variáveis do bloco "Tema institucional" do CSS (`--green`, `--gdark`, `--bg`); a paleta é uma estimativa e pode ser trocada ali.
- **Prova sem distrações:** ao clicar em "Começar", só a prova aparece (sem menu, barra lateral, anotações, modo foco ou botão Simular). O aluno só volta ao site ao finalizar ("Finalizar prova" ou "Entregar prova"). O botão "Sair" foi removido e fechar a aba mostra um aviso do navegador.
