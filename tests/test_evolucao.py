from app.main import detectar_horario_estranho, historico

def test_madrugada():
    a = detectar_horario_estranho("03:12:44 Accepted password for admin from 5.5.5.5")
    assert a and a[0]["regra"] == "acesso_madrugada"

def test_horario_normal():
    assert detectar_horario_estranho("14:00 Accepted password from 5.5.5.5") == []

def test_historico_lista():
    assert isinstance(historico(), list)
