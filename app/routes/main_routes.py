from flask import Blueprint, request, render_template, redirect, url_for
from flask_login import login_required

from sqlalchemy.orm import selectinload

from app.models import Curso, Material, Classe_Tag, Tag

main_bp = Blueprint("main", __name__)


@main_bp.route('/')
def inicio():
    return render_template('main/inicio.html')

@main_bp.app_context_processor
def injetar_filtros():
    return{
        "filtro_cursos": Curso.query.order_by(Curso.nome).all(),
        "filtro_classes": Classe_Tag.query.options(selectinload(Classe_Tag.tags)).order_by(Classe_Tag.nome).all(),
        "cursos_sel": [c for c in request.args.getlist("curso") if c.strip()],
        "tags_sel": request.args.getlist("tag", type=int),
    }

@main_bp.route('/home')
def home():
    cursos = Curso.query.all()
    materiais = Material.query.order_by(Material.data_publicacao.desc()).all()
    return render_template('main/home.html', materiais=materiais, cursos=cursos)

@main_bp.route('/busca')
@login_required
def busca():
    termo = request.args.get('q', '').strip()
    cursos_sel = [c for c in request.args.getlist('curso') if c.strip()]
    tags_sel = request.args.getlist('tag', type=int)

    consulta = Material.query

    if termo:
        consulta = consulta.filter(Material.titulo.ilike(f'%{termo}%'))
    if cursos_sel:
        consulta = consulta.join(Curso).filter(Curso.nome.in_(cursos_sel))
    if tags_sel:
        consulta = consulta.filter(Material.tags.any(Tag.id_tag.in_(tags_sel)))

    materiais = consulta.order_by(Material.id_material.desc()).all()
    return render_template('main/busca.html', materiais=materiais, termo=termo)