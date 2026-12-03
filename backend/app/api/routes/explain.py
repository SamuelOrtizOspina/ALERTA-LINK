"""
POST /explain - por que el modelo de aprendizaje automatico dijo lo que dijo.

Devuelve la probabilidad de phishing, los aportes de cada caracteristica de
esa URL (cuantos puntos sube o baja el riesgo) y una frase de resumen, mas la
importancia global de las caracteristicas. Toda la logica esta en
app/services/explicacion.py.
"""

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from slowapi import Limiter
from slowapi.util import get_remote_address

from app.core.security import validate_and_normalize_url
from app.services import explicacion
from app.services.predictor import predictor

router = APIRouter()
limiter = Limiter(key_func=get_remote_address)


class ExplainRequest(BaseModel):
    url: str = Field(..., max_length=2048, description="URL a explicar")


@router.post("/explain", tags=["Analysis"])
@limiter.limit("30/minute")
def explicar_url(request: Request, data: ExplainRequest):
    normalizada, error = validate_and_normalize_url(data.url)
    if error:
        raise HTTPException(status_code=400, detail=error)
    if not (predictor.is_loaded() or predictor.load_model()):
        raise HTTPException(status_code=503, detail="El modelo no esta cargado")
    resultado = explicacion.explicar(normalizada, predictor.pipeline, predictor.feature_names)
    resultado["url"] = data.url
    resultado["importancia_global"] = explicacion.importancia_global()
    return resultado
